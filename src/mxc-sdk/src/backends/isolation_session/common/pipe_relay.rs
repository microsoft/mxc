// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Pipe relay primitives used by the IsolationSession backend to bridge
//! wxc-exec's stdio with the agent process's pipe handles across the
//! desktop-session boundary.
//!
//! Two relay variants:
//! - [`create_relay_thread`] — cancellable and progress-reporting; used for
//!   stdout / stderr and pipe/file-backed stdin. Ends at EOF or when its
//!   [`PipeReadCanceller`] fires.
//! - [`create_relay_thread_with_stop`] — stop-event-aware; used for
//!   console-backed stdin when the agent can exit while the local stdin handle
//!   remains open.

use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::mxc_common::error::WxcError;
use crate::mxc_common::process_util::{InterruptiblePipeReader, OwnedHandle, PipeReadCanceller};
use crate::mxc_common::sandbox_process::StreamCloser;

use crate::windows::*;

const BUFFER_SIZE: u32 = 4096;
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(200);

pub(super) fn duplicate_handle(handle: HANDLE) -> Result<OwnedHandle, WxcError> {
    let mut duplicated = HANDLE::default();
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &mut duplicated,
            0,
            false.into(),
            DUPLICATE_SAME_ACCESS as u32,
        )
        .ok()
    }
    .map_err(|e| WxcError::Process(format!("DuplicateHandle for pipe relay failed: {}", e)))?;
    Ok(OwnedHandle::new(duplicated))
}

/// Parameters for a pipe relay thread. The thread reads `reader` and writes
/// every chunk to `h_write`, flushing after each write.
///
/// `progress_bytes` is bumped after each successful destination write. The
/// teardown path polls it to distinguish a healthy slow drain from a relay that
/// is stuck because a child process still holds the pipe open.
///
/// # Ownership
/// Ownership of this struct transfers to the relay thread, which frees it on
/// exit. The caller must **not** keep or free it. Both handles are owned.
struct PipeRelayParams {
    reader: InterruptiblePipeReader,
    h_write: OwnedHandle,
    progress_bytes: Arc<AtomicU64>,
    stdin_closer: Option<StdinCloser>,
}

/// Called once after stdin EOF and release of the relay's writer.
pub(super) type StdinCloser = Box<dyn FnOnce() + Send>;

pub(super) struct PipeRelay {
    thread: OwnedHandle,
    canceller: PipeReadCanceller,
    progress_bytes: Arc<AtomicU64>,
}

impl PipeRelay {
    pub(super) fn into_thread_and_canceller(self) -> (OwnedHandle, PipeReadCanceller) {
        (self.thread, self.canceller)
    }

    pub(super) fn thread(&self) -> &OwnedHandle {
        &self.thread
    }

    pub(super) fn cancel_read(&self) {
        self.canceller.close();
    }

    fn progress_bytes(&self) -> u64 {
        self.progress_bytes.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutputRelayDrain {
    Drained,
    GaveUp,
}

/// Thread procedure for relaying data between two handles.
///
/// # Safety
/// `param` must be the `Box::into_raw` pointer produced by
/// [`create_relay_thread`], passed exactly once.
unsafe extern "system" fn pipe_relay_thread_proc(param: *mut core::ffi::c_void) -> u32 {
    // Reclaim ownership at entry so every exit path below frees exactly once,
    // and so the params outlive the thread's use of them regardless of what
    // the spawning frame does. This is what makes an unjoined thread sound.
    let mut params = unsafe { Box::from_raw(param as *mut PipeRelayParams) };
    let mut buffer = [0u8; BUFFER_SIZE as usize];

    let source_ended = loop {
        let bytes_read = match params.reader.read(&mut buffer) {
            Ok(0) => break !params.reader.was_cancelled(),
            Err(_) => break false,
            Ok(n) => n,
        };

        let mut bytes_written = 0u32;
        if !WriteFile(
            params.h_write.get(),
            buffer[..bytes_read].as_ptr().cast(),
            buffer[..bytes_read].len() as u32,
            &mut bytes_written,
            std::ptr::null_mut(),
        )
        .as_bool()
            || bytes_written as usize != bytes_read
        {
            break false;
        }
        params
            .progress_bytes
            .fetch_add(bytes_written as u64, Ordering::Relaxed);

        let _ = FlushFileBuffers(params.h_write.get());
    };

    let stdin_closer = params.stdin_closer.take();
    // Release the relay's writer before asking the platform to deliver EOF.
    drop(params);
    if source_ended {
        if let Some(stdin_closer) = stdin_closer {
            // A callback must not unwind through the native thread entry point.
            let _ = catch_unwind(AssertUnwindSafe(stdin_closer));
        }
    }

    0
}

/// Create a relay thread via `CreateThread`, returning a `PipeRelay` that
/// wraps the thread handle, a read canceller, and a shared progress counter.
///
/// The thread reads a **duplicate** of `h_read` and writes a **duplicate** of
/// `h_write`, so releasing either source handle cannot invalidate it, and
/// joining is not required for memory safety — an abandoned relay thread reads
/// memory and handles it owns.
pub(super) unsafe fn create_relay_thread(
    h_read: HANDLE,
    h_write: HANDLE,
) -> Result<PipeRelay, WxcError> {
    unsafe { create_relay_thread_with_stdin_closer(h_read, h_write, None) }
}

/// Create a pipe relay with optional platform stdin closure at uncancelled EOF.
///
/// # Safety
/// Both handles must be valid while they are duplicated during setup.
pub(super) unsafe fn create_relay_thread_with_stdin_closer(
    h_read: HANDLE,
    h_write: HANDLE,
    stdin_closer: Option<StdinCloser>,
) -> Result<PipeRelay, WxcError> {
    let reader = InterruptiblePipeReader::new(duplicate_handle(h_read)?);
    let canceller = reader.canceller();
    let progress_bytes = Arc::new(AtomicU64::new(0));
    let raw = Box::into_raw(Box::new(PipeRelayParams {
        reader,
        h_write: duplicate_handle(h_write)?,
        progress_bytes: Arc::clone(&progress_bytes),
        stdin_closer,
    }));
    match unsafe {
        check_handle(CreateThread(
            std::ptr::null_mut(),
            0,
            Some(pipe_relay_thread_proc),
            raw as *mut core::ffi::c_void,
            0u32,
            std::ptr::null_mut(),
        ))
    } {
        Ok(handle) => Ok(PipeRelay {
            thread: OwnedHandle::new(handle),
            canceller,
            progress_bytes,
        }),
        Err(e) => {
            // The thread never started, so nothing will run the proc that
            // frees the box. Reclaim it here or it leaks.
            drop(unsafe { Box::from_raw(raw) });
            Err(WxcError::Process(format!(
                "CreateThread for pipe relay failed: {}",
                e
            )))
        }
    }
}

/// Wait for output relays to finish while they are still making progress.
///
/// Each successful output write restarts the idle timeout, but not the overall
/// timeout. On timeout, reads cancel. Blocked writes or flushes cannot be
/// cancelled, so callers must also limit how long they wait for the relay
/// threads to exit.
pub(super) fn drain_output_relays_within(
    relays: &[&PipeRelay],
    idle_window: Duration,
    absolute_cap: Duration,
) -> Result<OutputRelayDrain, WxcError> {
    if relays.is_empty() {
        return Ok(OutputRelayDrain::Drained);
    }

    let handles: Vec<HANDLE> = relays.iter().map(|relay| relay.thread().get()).collect();
    let started = Instant::now();
    let mut idle_started = started;
    let mut last_progress = total_progress(relays);

    loop {
        let now = Instant::now();
        let progress = total_progress(relays);
        if progress != last_progress {
            last_progress = progress;
            idle_started = now;
        }

        let idle_elapsed = now.saturating_duration_since(idle_started);
        let total_elapsed = now.saturating_duration_since(started);
        let remaining_idle = idle_window.saturating_sub(idle_elapsed);
        let remaining_cap = absolute_cap.saturating_sub(total_elapsed);
        let wait_for = DRAIN_POLL_INTERVAL.min(remaining_idle).min(remaining_cap);
        // SAFETY: relays own all handles throughout the wait.
        match unsafe {
            WaitForMultipleObjects(
                handles.len() as u32,
                handles.as_ptr(),
                true.into(),
                wait_for.as_millis() as u32,
            )
        } {
            value if value == WAIT_OBJECT_0.0 as u32 => return Ok(OutputRelayDrain::Drained),
            value if value == WAIT_TIMEOUT as u32 => {
                if idle_elapsed >= idle_window || total_elapsed >= absolute_cap {
                    for relay in relays {
                        relay.cancel_read();
                    }
                    return Ok(OutputRelayDrain::GaveUp);
                }
            }
            _ => {
                return Err(WxcError::Process(format!(
                    "WaitForMultipleObjects for output relays failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
    }
}

fn total_progress(relays: &[&PipeRelay]) -> u64 {
    relays
        .iter()
        .map(|relay| relay.progress_bytes())
        .sum::<u64>()
}

// ── Stop-event-aware pipe relay ────────────────────────────────────────────
//
// Used for the IsolationSession stdin relay when wxc-exec's stdin is a console
// handle and the agent process can exit naturally while that handle remains
// open. Without an external signal the relay sits in `ReadFile` forever.
//
// `CancelSynchronousIo` is the obvious alternative but has documented edge
// cases on console handles, and wxc-exec's stdin is a console handle in the
// dominant `spawnSandbox` (node-pty) and direct-cmd cases. The output relays
// read anonymous pipes, where that objection does not apply, and use
// [`PipeReadCanceller`] instead.
//
// `h_read` MUST be a waitable handle whose signal state correctly reflects
// "input available" (a console input handle is the canonical case; events
// also work). Anonymous pipe handles are NOT supported: they appear "always
// signalled when open", so the wait returns immediately, the relay enters
// `ReadFile`, and from there the stop event cannot interrupt it. For
// pipe-backed stdin, use the simpler EOF-driven
// `create_relay_thread` and rely on natural EOF or its canceller for cleanup.

/// Parameters for a stop-event-aware relay thread. The thread loops
/// `WaitForMultipleObjects({h_stop_event, h_read})`; copies a chunk when
/// `h_read` is ready; exits when `h_stop_event` is signalled, on read EOF,
/// on read error, on write error, or on `WaitForMultipleObjects` failure.
///
/// `h_stop_event` should be a manual-reset event so the relay observes it
/// even if signalled before the next loop iteration.
///
/// `h_read` must be a waitable handle (console input, event). Anonymous
/// pipes are not supported — see module-level comment above.
///
/// # Ownership
/// Ownership of this struct transfers to the relay thread, which frees it on
/// exit. The caller must **not** keep or free it. `h_write` and `h_stop_event`
/// are owned duplicates; `h_read` is borrowed — see the safety contract on
/// [`create_relay_thread_with_stop`].
pub(super) struct PipeRelayWithStopParams {
    pub h_read: HANDLE,
    pub h_write: OwnedHandle,
    pub h_stop_event: OwnedHandle,
}

/// Thread procedure for a stop-event-aware relay.
///
/// # Safety
/// `param` must be the `Box::into_raw` pointer produced by
/// [`create_relay_thread_with_stop`], passed exactly once.
unsafe extern "system" fn pipe_relay_with_stop_thread_proc(param: *mut core::ffi::c_void) -> u32 {
    // Reclaim ownership at entry — see `pipe_relay_thread_proc`.
    let params = unsafe { Box::from_raw(param as *mut PipeRelayWithStopParams) };
    let mut buffer = [0u8; BUFFER_SIZE as usize];
    let wait_handles = [params.h_stop_event.get(), params.h_read];

    loop {
        let wait_result = WaitForMultipleObjects(
            wait_handles.len() as u32,
            wait_handles.as_ptr(),
            false.into(),
            u32::MAX,
        );
        // `WAIT_OBJECT_0 + 1` means `h_read` signalled (data available or EOF).
        // Anything else (stop event = `WAIT_OBJECT_0`, `WAIT_FAILED`, etc.) → exit.
        if wait_result != WAIT_OBJECT_0.0 as u32 + 1 {
            break;
        }

        let mut bytes_read = 0u32;
        if !ReadFile(
            params.h_read,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut bytes_read,
            std::ptr::null_mut(),
        )
        .as_bool()
            || bytes_read == 0
        {
            break;
        }

        let mut bytes_written = 0u32;
        if !WriteFile(
            params.h_write.get(),
            buffer[..bytes_read as usize].as_ptr().cast(),
            buffer[..bytes_read as usize].len() as u32,
            &mut bytes_written,
            std::ptr::null_mut(),
        )
        .as_bool()
            || bytes_written != bytes_read
        {
            break;
        }

        let _ = FlushFileBuffers(params.h_write.get());
    }

    0
}

/// Create a stop-event-aware relay thread via `CreateThread`. Returns the
/// thread HANDLE wrapped in `OwnedHandle`.
///
/// Takes `params` by value and moves it to the heap for the thread to own and
/// free — see [`create_relay_thread`].
///
/// # Safety
/// `h_read` is borrowed and must remain valid until the thread exits.
pub(super) unsafe fn create_relay_thread_with_stop(
    params: PipeRelayWithStopParams,
) -> Result<OwnedHandle, WxcError> {
    let raw = Box::into_raw(Box::new(params));
    match unsafe {
        check_handle(CreateThread(
            std::ptr::null_mut(),
            0,
            Some(pipe_relay_with_stop_thread_proc),
            raw as *mut core::ffi::c_void,
            0u32,
            std::ptr::null_mut(),
        ))
    } {
        Ok(handle) => Ok(OwnedHandle::new(handle)),
        Err(e) => {
            drop(unsafe { Box::from_raw(raw) });
            Err(WxcError::Process(format!(
                "CreateThread for stop-aware pipe relay failed: {}",
                e
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::process_util::{create_std_pipes, read_from_pipe, SendOwnedHandle};
    use crate::mxc_common::string_util;
    use std::sync::atomic::AtomicUsize;

    use windows_core::{PCWSTR, PWSTR};

    /// Creates a non-inheritable pipe pair for use in tests. Unlike
    /// `create_std_pipes`, neither end is marked inheritable, which prevents
    /// handles from leaking into child processes spawned by other tests
    /// running concurrently (cargo test runs in parallel). Leaked write-ends
    /// would keep pipes open and cause `read_from_pipe` to block.
    fn create_test_pipes() -> (OwnedHandle, OwnedHandle) {
        let mut h_read = HANDLE::default();
        let mut h_write = HANDLE::default();
        unsafe {
            CreatePipe(&mut h_read, &mut h_write, std::ptr::null_mut(), 0).unwrap();
        }
        (OwnedHandle::new(h_read), OwnedHandle::new(h_write))
    }

    /// Helper: create a manual-reset, initially-unsignalled event for tests.
    fn create_test_stop_event() -> OwnedHandle {
        unsafe {
            let h = check_handle(CreateEventW(
                std::ptr::null_mut(),
                true.into(),
                false.into(),
                PCWSTR::null(),
            ))
            .unwrap();
            OwnedHandle::new(h)
        }
    }

    /// Helper: spawn a child process with specified std handles.
    /// Returns (process_handle, thread_handle).
    fn spawn_child(
        cmd: &str,
        stdin: Option<HANDLE>,
        stdout: Option<HANDLE>,
        stderr: Option<HANDLE>,
    ) -> (OwnedHandle, OwnedHandle) {
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES as u32,
            hStdInput: stdin.unwrap_or_default(),
            hStdOutput: stdout.unwrap_or_default(),
            hStdError: stderr.unwrap_or_default(),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let mut cmd_wide = string_util::to_wide(cmd);

        unsafe {
            CreateProcessW(
                PCWSTR::null(),
                PWSTR(cmd_wide.as_mut_ptr()),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                true.into(),
                CREATE_NO_WINDOW as u32,
                std::ptr::null_mut(),
                PCWSTR::null(),
                std::ptr::from_ref(&si).cast_mut(),
                &mut pi,
            )
            .unwrap();
        }
        (OwnedHandle::new(pi.hProcess), OwnedHandle::new(pi.hThread))
    }

    #[test]
    fn test_pipe_relay_copies_data() {
        // Create two pipe pairs: source and destination.
        // Relay thread reads from source_read and writes to dest_write.
        // We write to source_write and read from dest_read to verify the relay.
        let (source_read, source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();

        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };

        // Read from dest concurrently — the relay calls FlushFileBuffers after
        // each write, which blocks until the reader drains the pipe buffer.
        // Without a concurrent reader the relay and main thread deadlock.
        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        // Write test data to the source pipe
        let test_data = b"Hello from relay test!";
        let mut bytes_written = 0u32;
        unsafe {
            WriteFile(
                source_write.get(),
                test_data.as_ptr().cast(),
                test_data.len() as u32,
                &mut bytes_written,
                std::ptr::null_mut(),
            )
            .unwrap();
        }

        // Close the source write end to signal EOF to the relay thread.
        // drop() calls CloseHandle via OwnedHandle::Drop.
        drop(source_write);

        // Wait for relay thread to finish
        unsafe {
            WaitForSingleObject(relay.thread().get(), 5000);
        }

        // Close the dest write end so the reader sees EOF
        drop(dest_write);

        let output = reader.join().unwrap();
        assert_eq!(output, "Hello from relay test!");
    }

    #[test]
    fn stdin_eof_closes_the_writer_before_calling_the_closer() {
        for payload in [b"".as_slice(), b"finite input\r\n".as_slice()] {
            let (source_read, source_write) = create_test_pipes();
            let (mut dest_read, dest_write) = create_test_pipes();
            let mut probe = duplicate_handle(dest_read.get()).unwrap();
            let probe = SendOwnedHandle::take(&mut probe);
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let closer: StdinCloser = Box::new(move || {
                let error = unsafe {
                    PeekNamedPipe(
                        probe.get(),
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                    .ok()
                }
                .expect_err("the relay's writer must be closed before the callback");
                assert_eq!(
                    error.code(),
                    WIN32_ERROR(ERROR_BROKEN_PIPE as u32).to_hresult()
                );
                callback_calls.fetch_add(1, Ordering::SeqCst);
            });
            let relay = unsafe {
                create_relay_thread_with_stdin_closer(
                    source_read.get(),
                    dest_write.get(),
                    Some(closer),
                )
            }
            .unwrap();
            drop(dest_write);
            let dest_send = SendOwnedHandle::take(&mut dest_read);
            let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

            let mut written = 0;
            unsafe {
                WriteFile(
                    source_write.get(),
                    payload.as_ptr().cast(),
                    payload.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            }
            .unwrap();
            assert_eq!(written as usize, payload.len());
            drop(source_write);

            assert_eq!(
                unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
                WAIT_OBJECT_0.0 as u32
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(reader.join().unwrap().as_bytes(), payload);
        }
    }

    #[test]
    fn stdin_empty_pipe_message_does_not_close_the_workload_input() {
        use crate::windows::*;
        use std::os::windows::io::AsRawHandle;

        for cancel in [false, true] {
            let name = format!(
                r"\\.\pipe\mxc-stdin-eof-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            );
            let wide = string_util::to_wide(&name);
            // SAFETY: the name is NUL-terminated; neither handle is inherited.
            let source_read = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    PIPE_ACCESS_INBOUND as u32,
                    (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT) as u32,
                    1,
                    BUFFER_SIZE,
                    BUFFER_SIZE,
                    0,
                    std::ptr::null_mut(),
                )
            };
            assert!(
                !(source_read.is_null() || source_read == INVALID_HANDLE_VALUE),
                "{}",
                windows_core::Error::from_thread()
            );
            let source_read = OwnedHandle::new(source_read);
            let source_write = std::fs::OpenOptions::new().write(true).open(&name).unwrap();
            const PAYLOAD: &[u8] = b"data after an empty message";
            for message in [b"".as_slice(), PAYLOAD] {
                let mut written = 0;
                // SAFETY: the file owns the connected writer; the buffer is live.
                unsafe {
                    WriteFile(
                        source_write.as_raw_handle(),
                        message.as_ptr().cast(),
                        message.len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                }
                .unwrap();
                assert_eq!(written as usize, message.len());
            }

            let (dest_read, dest_write) = create_test_pipes();
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let relay = unsafe {
                create_relay_thread_with_stdin_closer(
                    source_read.get(),
                    dest_write.get(),
                    Some(Box::new(move || {
                        callback_calls.fetch_add(1, Ordering::SeqCst);
                    })),
                )
            }
            .unwrap();
            drop(dest_write);
            let mut reader = std::fs::File::from(dest_read.try_into_std_owned_handle().unwrap());
            let (sent, received) = std::sync::mpsc::channel();
            let reader_thread = std::thread::spawn(move || {
                let mut output = [0; PAYLOAD.len()];
                let result = reader.read_exact(&mut output).map(|()| output);
                sent.send(result).unwrap();
            });
            let output = received
                .recv_timeout(Duration::from_secs(5))
                .expect("relay stalled");
            reader_thread.join().unwrap();
            assert_eq!(
                output.expect("data after the empty message must arrive"),
                PAYLOAD
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                unsafe { WaitForSingleObject(relay.thread().get(), 0) },
                WAIT_TIMEOUT as u32
            );

            if cancel {
                relay.cancel_read();
            } else {
                drop(source_write);
            }
            assert_eq!(
                unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
                WAIT_OBJECT_0.0 as u32
            );
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(!cancel));
        }
    }

    #[test]
    fn stdin_file_and_nul_eof_call_the_closer() {
        use std::io::{Seek, Write};
        use std::os::windows::io::AsRawHandle;

        let payload = b"finite file input";
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(payload).unwrap();
        file.rewind().unwrap();
        for (source, expected) in [
            (file, payload.as_slice()),
            (tempfile::tempfile().unwrap(), b"".as_slice()),
            (std::fs::File::open("NUL").unwrap(), b"".as_slice()),
        ] {
            let mut destination = tempfile::tempfile().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let relay = unsafe {
                create_relay_thread_with_stdin_closer(
                    source.as_raw_handle(),
                    destination.as_raw_handle(),
                    Some(Box::new(move || {
                        callback_calls.fetch_add(1, Ordering::SeqCst);
                    })),
                )
            }
            .unwrap();
            assert_eq!(
                unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
                WAIT_OBJECT_0.0 as u32
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            destination.rewind().unwrap();
            let mut output = Vec::new();
            destination.read_to_end(&mut output).unwrap();
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn stdin_closer_is_not_called_on_copy_errors() {
        for fail_read in [true, false] {
            let (source_read, source_write) = create_test_pipes();
            let (dest_read, dest_write) = create_test_pipes();
            let unreadable = create_test_stop_event();
            drop(dest_read);
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let closer: StdinCloser = Box::new(move || {
                callback_calls.fetch_add(1, Ordering::SeqCst);
            });
            let relay = unsafe {
                create_relay_thread_with_stdin_closer(
                    if fail_read {
                        unreadable.get()
                    } else {
                        source_read.get()
                    },
                    dest_write.get(),
                    Some(closer),
                )
            }
            .unwrap();
            if !fail_read {
                let mut written = 0;
                unsafe {
                    WriteFile(
                        source_write.get(),
                        b"input".as_ptr().cast(),
                        b"input".len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                }
                .unwrap();
            }
            assert_eq!(
                unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
                WAIT_OBJECT_0.0 as u32
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn stdin_closer_panic_does_not_abort_the_relay() {
        let (source_read, source_write) = create_test_pipes();
        let (dest_read, dest_write) = create_test_pipes();
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let closer: StdinCloser = Box::new(move || {
            callback_calls.fetch_add(1, Ordering::SeqCst);
            panic!("injected stdin relay callback panic");
        });
        let relay = unsafe {
            create_relay_thread_with_stdin_closer(source_read.get(), dest_write.get(), Some(closer))
        }
        .unwrap();
        drop(dest_write);
        drop(source_write);
        assert_eq!(
            unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
            WAIT_OBJECT_0.0 as u32
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let error = unsafe {
            PeekNamedPipe(
                dest_read.get(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
            .ok()
        }
        .expect_err("the callback must not keep the writer open");
        assert_eq!(
            error.code(),
            WIN32_ERROR(ERROR_BROKEN_PIPE as u32).to_hresult()
        );
    }

    /// The write end stays open, so the relay's `ReadFile` never reaches EOF.
    /// Cancelling it must still end the thread.
    ///
    /// This is the case a descendant that inherited the agent's write ends
    /// produces: the workload exits, the descendant holds the pipe, and a join
    /// waiting for EOF waits for the descendant's whole lifetime.
    #[test]
    fn a_cancelled_relay_exits_while_the_write_end_is_still_open() {
        let (source_read, _source_write) = create_test_pipes();
        let (_dest_read, dest_write) = create_test_pipes();

        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };

        // Parked in `ReadFile`: nothing was written and `_source_write` keeps
        // the pipe from reporting EOF.
        assert_eq!(
            unsafe { WaitForSingleObject(relay.thread().get(), 250) },
            WAIT_TIMEOUT as u32,
            "the relay should still be blocked before the cancel"
        );

        relay.cancel_read();

        assert_eq!(
            unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
            WAIT_OBJECT_0.0 as u32,
            "the cancelled relay should exit without EOF"
        );
    }

    /// Pipe-backed stdin uses `create_relay_thread` so shutdown can cancel the
    /// blocked source read. Once cancelled, the relay must also release its
    /// duplicate of the agent stdin write handle so the reader observes EOF.
    #[test]
    fn a_cancelled_stdin_pipe_relay_releases_its_destination_handle() {
        let (source_read, _source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();

        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let closer: StdinCloser = Box::new(move || {
            callback_calls.fetch_add(1, Ordering::SeqCst);
        });
        let (relay_thread, canceller) = unsafe {
            create_relay_thread_with_stdin_closer(source_read.get(), dest_write.get(), Some(closer))
        }
        .unwrap()
        .into_thread_and_canceller();

        // Mirror `process.Close()`: the caller drops its original agent-stdin
        // write handle while the relay's duplicate is still live.
        drop(dest_write);

        assert_eq!(
            unsafe { WaitForSingleObject(relay_thread.get(), 250) },
            WAIT_TIMEOUT as u32,
            "the relay should still be blocked before the cancel"
        );

        canceller.close();

        assert_eq!(
            unsafe { WaitForSingleObject(relay_thread.get(), 5000) },
            WAIT_OBJECT_0.0 as u32,
            "the cancelled stdin relay should exit promptly"
        );

        let dest_send = SendOwnedHandle::take(&mut dest_read);
        assert_eq!(read_from_pipe(dest_send.get()), "");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    /// Closing the source handle the relay was built from does not disturb it:
    /// it reads a duplicate. This is what lets `IsoSessionProcess::Close` run
    /// unconditionally.
    #[test]
    fn the_relay_reads_a_duplicate_of_the_source_handle() {
        let (source_read, source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();

        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };

        drop(source_read);

        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        let payload = b"still relayed";
        let mut written = 0u32;
        unsafe {
            WriteFile(
                source_write.get(),
                payload.as_ptr().cast(),
                payload.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
            .unwrap();
        }
        drop(source_write);

        assert_eq!(
            unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
            WAIT_OBJECT_0.0 as u32,
            "the relay should reach EOF on its own duplicate"
        );
        drop(dest_write);

        assert_eq!(reader.join().unwrap(), "still relayed");
    }

    #[test]
    fn test_pipe_relay_handles_large_data() {
        let (source_read, mut source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();

        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };

        // Write data larger than the pipe buffer (4096 bytes default).
        // Use ASCII to avoid from_utf8_lossy expansion of invalid bytes.
        let test_data: Vec<u8> = (0..10000).map(|i| b'A' + (i % 26) as u8).collect();
        let write_data = test_data.clone();
        let expected_len = test_data.len();

        // Read from dest in a concurrent thread to prevent deadlock —
        // the relay's WriteFile would block if the dest pipe buffer fills.
        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        // Write in a separate thread (pipe buffer can fill between write and relay).
        let send_write = SendOwnedHandle::take(&mut source_write);
        let writer = std::thread::spawn(move || {
            let mut bytes_written = 0u32;
            unsafe {
                let _ = WriteFile(
                    send_write.get(),
                    write_data.as_ptr().cast(),
                    write_data.len() as u32,
                    &mut bytes_written,
                    std::ptr::null_mut(),
                );
            }
            // SendOwnedHandle::Drop closes the handle, signaling EOF.
            drop(send_write);
        });

        writer.join().unwrap();
        // Wait for relay thread to finish (source EOF propagated)
        unsafe {
            WaitForSingleObject(relay.thread().get(), 5000);
        }
        // Close the dest write end so the reader sees EOF
        drop(dest_write);

        let output = reader.join().unwrap();
        assert_eq!(output.len(), expected_len);
    }

    /// Tests the production pattern: relay a child process's stdout to the
    /// parent. Mirrors the wxc-exec scenario where Process B writes output
    /// and the relay copies it for Process A to read.
    #[test]
    fn test_pipe_relay_child_stdout() {
        // child_stdout: inheritable write end (child writes here)
        let (child_stdout_read, child_stdout_write) = create_std_pipes(true).unwrap();
        // dest: non-inheritable (only the test reads here)
        let (mut dest_read, dest_write) = create_test_pipes();

        let relay =
            unsafe { create_relay_thread(child_stdout_read.get(), dest_write.get()).unwrap() };

        // Concurrent reader to avoid FlushFileBuffers deadlock
        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        let (child, _child_thread) = spawn_child(
            "cmd.exe /c echo hello from child process",
            None,
            Some(child_stdout_write.get()),
            None,
        );

        // Close parent's copy — child and relay still have theirs
        drop(child_stdout_write);

        // Child exits → last write-end closes → relay sees EOF → relay exits
        unsafe {
            WaitForSingleObject(child.get(), 10000);
            WaitForSingleObject(relay.thread().get(), 5000);
        }

        // Close relay's dest write so reader sees EOF
        drop(dest_write);

        let output = reader.join().unwrap();
        assert!(
            output.trim().contains("hello from child process"),
            "Expected child output relayed to dest, got: {:?}",
            output
        );
    }

    /// Tests the production pattern: relay data from the parent into a
    /// child process's stdin. Mirrors the wxc-exec scenario where Process A
    /// sends input that the relay copies to Process B's stdin.
    #[test]
    fn test_pipe_relay_child_stdin() {
        // source: non-inheritable (test writes here)
        let (source_read, source_write) = create_test_pipes();
        // child_stdin: inheritable read end (child reads from here)
        let (child_stdin_read, child_stdin_write) = create_std_pipes(false).unwrap();
        // child_stdout: inheritable write end (to capture child output)
        let (mut child_stdout_read, child_stdout_write) = create_std_pipes(true).unwrap();

        // Relay: test input → child stdin
        let relay =
            unsafe { create_relay_thread(source_read.get(), child_stdin_write.get()).unwrap() };

        // findstr /R "." echoes all non-empty lines from stdin to stdout
        let (child, _child_thread) = spawn_child(
            "cmd.exe /c findstr /R \".\"",
            Some(child_stdin_read.get()),
            Some(child_stdout_write.get()),
            None,
        );

        // Close parent copies of child-side handles
        drop(child_stdin_read);
        drop(child_stdout_write);

        // Read child stdout concurrently
        let stdout_send = SendOwnedHandle::take(&mut child_stdout_read);
        let reader = std::thread::spawn(move || read_from_pipe(stdout_send.get()));

        // Write data through: test → source → relay → child stdin
        let mut bw = 0u32;
        unsafe {
            WriteFile(
                source_write.get(),
                b"relayed to child\r\n".as_ptr().cast(),
                b"relayed to child\r\n".len() as u32,
                &mut bw,
                std::ptr::null_mut(),
            )
            .unwrap();
        }
        // Close source → relay sees EOF → relay exits
        drop(source_write);

        unsafe {
            WaitForSingleObject(relay.thread().get(), 5000);
        }

        // Close child_stdin_write → child sees EOF → child exits
        drop(child_stdin_write);

        unsafe {
            WaitForSingleObject(child.get(), 10000);
        }

        let output = reader.join().unwrap();
        assert!(
            output.contains("relayed to child"),
            "Expected relayed input in child output, got: {:?}",
            output
        );
    }

    #[test]
    fn output_drain_waits_for_all_relays_to_exit() {
        let (first_read, first_write) = create_test_pipes();
        let (second_read, mut second_write) = create_test_pipes();
        let (_destination_read, destination_write) = create_test_pipes();
        let first =
            unsafe { create_relay_thread(first_read.get(), destination_write.get()).unwrap() };
        let second =
            unsafe { create_relay_thread(second_read.get(), destination_write.get()).unwrap() };
        drop(first_write);
        assert_eq!(
            unsafe { WaitForSingleObject(first.thread().get(), 1000) },
            WAIT_OBJECT_0.0 as u32
        );

        let source = SendOwnedHandle::take(&mut second_write);
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            drop(source);
        });
        let result = drain_output_relays_within(
            &[&first, &second],
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        let second_finished = unsafe { WaitForSingleObject(second.thread().get(), 0) };
        writer.join().unwrap();

        assert_eq!(result, OutputRelayDrain::Drained);
        assert_eq!(
            second_finished, WAIT_OBJECT_0.0 as u32,
            "must wait for both relays"
        );
        assert_eq!(
            drain_output_relays_within(&[&first, &second], Duration::ZERO, Duration::ZERO).unwrap(),
            OutputRelayDrain::Drained,
            "finished relays must be recognized even with no remaining drain time"
        );
    }

    #[test]
    fn output_drain_without_relays_finishes_immediately() {
        assert_eq!(
            drain_output_relays_within(&[], Duration::ZERO, Duration::ZERO).unwrap(),
            OutputRelayDrain::Drained
        );
    }

    #[test]
    fn output_drain_reports_a_failed_thread_wait() {
        let (source_read, _source_write) = create_test_pipes();
        let (_destination_read, destination_write) = create_test_pipes();
        let mut relay =
            unsafe { create_relay_thread(source_read.get(), destination_write.get()).unwrap() };
        let thread = std::mem::replace(&mut relay.thread, OwnedHandle::new(HANDLE::default()));
        let result =
            drain_output_relays_within(&[&relay], Duration::from_secs(1), Duration::from_secs(2));
        relay.cancel_read();
        assert_eq!(
            unsafe { WaitForSingleObject(thread.get(), 1000) },
            WAIT_OBJECT_0.0 as u32
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("WaitForMultipleObjects"),
            "wait failures must not be reported as successful draining"
        );
    }

    #[test]
    fn output_drain_extends_while_progress_continues() {
        let (source_read, mut source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();
        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };

        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        let source_send = SendOwnedHandle::take(&mut source_write);
        let writer = std::thread::spawn(move || {
            for _ in 0..8 {
                let mut written = 0u32;
                unsafe {
                    WriteFile(
                        source_send.get(),
                        b"chunk\n".as_ptr().cast(),
                        b"chunk\n".len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                    .unwrap();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(source_send);
        });

        let started = Instant::now();
        let result = drain_output_relays_within(
            &[&relay],
            Duration::from_millis(100),
            Duration::from_secs(2),
        )
        .unwrap();
        let elapsed = started.elapsed();

        writer.join().unwrap();
        drop(dest_write);
        let output = reader.join().unwrap();

        assert_eq!(result, OutputRelayDrain::Drained);
        assert!(
            elapsed >= Duration::from_millis(120),
            "the drain returned before the slow producer finished: {elapsed:?}"
        );
        assert_eq!(output, "chunk\n".repeat(8));
    }

    #[test]
    fn output_drain_cancels_and_releases_handles_once_idle() {
        let (source_read, source_write) = create_test_pipes();
        let (dest_read, dest_write) = create_test_pipes();
        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };
        drop(source_read);
        drop(dest_write);

        let started = Instant::now();
        let result = drain_output_relays_within(
            &[&relay],
            Duration::from_millis(30),
            Duration::from_millis(500),
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(result, OutputRelayDrain::GaveUp);
        assert!(
            elapsed < Duration::from_secs(2),
            "the drain must be bounded, took {elapsed:?}"
        );

        assert_eq!(
            unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
            WAIT_OBJECT_0.0 as u32,
            "the relay must exit while the source writer is still open"
        );
        let mut written = 0;
        let error = unsafe {
            WriteFile(
                source_write.get(),
                b"still open".as_ptr().cast(),
                b"still open".len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
            .ok()
        }
        .unwrap_err();
        assert!(
            error.code() == WIN32_ERROR(ERROR_BROKEN_PIPE as u32).to_hresult()
                || error.code() == WIN32_ERROR(ERROR_NO_DATA as u32).to_hresult(),
            "expected the relay's source duplicate to be closed: {error}"
        );
        assert_eq!(
            read_from_pipe(dest_read.get()),
            "",
            "destination must reach EOF"
        );
    }

    #[test]
    fn output_drain_honors_absolute_cap_while_progress_continues() {
        let (source_read, mut source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();
        let relay = unsafe { create_relay_thread(source_read.get(), dest_write.get()).unwrap() };
        drop(source_read);
        drop(dest_write);

        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));
        let source_send = SendOwnedHandle::take(&mut source_write);
        let writer = std::thread::spawn(move || {
            for _ in 0..200 {
                let mut written = 0;
                if let Err(error) = unsafe {
                    WriteFile(
                        source_send.get(),
                        b"chunk\n".as_ptr().cast(),
                        b"chunk\n".len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                    .ok()
                } {
                    assert!(
                        error.code() == WIN32_ERROR(ERROR_BROKEN_PIPE as u32).to_hresult()
                            || error.code() == WIN32_ERROR(ERROR_NO_DATA as u32).to_hresult(),
                        "expected cancellation to close the reader: {error}"
                    );
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let cap = Duration::from_millis(600);
        let started = Instant::now();
        let result =
            drain_output_relays_within(&[&relay], Duration::from_millis(300), cap).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(
            unsafe { WaitForSingleObject(relay.thread().get(), 5000) },
            WAIT_OBJECT_0.0 as u32
        );
        writer.join().unwrap();
        let output = reader.join().unwrap();

        assert_eq!(result, OutputRelayDrain::GaveUp);
        assert!(
            elapsed >= cap,
            "the idle timer fired during progress: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1600),
            "cap was exceeded: {elapsed:?}"
        );
        assert!(output.len() >= 12 && output.len() < 200 * 6);
        assert_eq!(output, "chunk\n".repeat(output.len() / 6));
        assert_eq!(relay.progress_bytes(), output.len() as u64);
    }

    // ── Tests for `create_relay_thread_with_stop` ──────────────────────────
    //
    // These exercise the stop-event-aware relay variant. Cancellation (test #1)
    // is the load-bearing case: it's the reason this primitive exists and
    // distinguishes it from the EOF-driven `create_relay_thread`.

    #[test]
    fn test_pipe_relay_with_stop_exits_on_stop_event() {
        // Core cancellation case: relay is blocked in WaitForMultipleObjects
        // (no data on h_read, h_read not closed). Signal the stop event;
        // verify the relay exits within a short timeout.
        let (source_read, _source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();
        let stop_event = create_test_stop_event();

        let params = PipeRelayWithStopParams {
            h_read: source_read.get(),
            h_write: duplicate_handle(dest_write.get()).unwrap(),
            h_stop_event: duplicate_handle(stop_event.get()).unwrap(),
        };
        let relay_thread = unsafe { create_relay_thread_with_stop(params).unwrap() };

        // Source has no data and is not closed → relay sits in
        // WaitForMultipleObjects. Without the stop event it would hang.
        unsafe {
            SetEvent(stop_event.get()).unwrap();
        }

        let wait_result = unsafe { WaitForSingleObject(relay_thread.get(), 5000) };
        assert_eq!(
            wait_result, WAIT_OBJECT_0.0 as u32,
            "Relay did not exit within 5s of stop event"
        );

        // Drain the dest pipe so its handles can drop cleanly.
        drop(dest_write);
        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let _ = std::thread::spawn(move || read_from_pipe(dest_send.get())).join();
    }

    #[test]
    fn test_pipe_relay_with_stop_exits_on_read_eof() {
        // Stop event never signalled; source closed → read EOF → relay exits.
        let (source_read, source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();
        let stop_event = create_test_stop_event();

        let params = PipeRelayWithStopParams {
            h_read: source_read.get(),
            h_write: duplicate_handle(dest_write.get()).unwrap(),
            h_stop_event: duplicate_handle(stop_event.get()).unwrap(),
        };
        let relay_thread = unsafe { create_relay_thread_with_stop(params).unwrap() };

        // Concurrent reader (no-op here, but defensive in case data flows on
        // any FlushFileBuffers iteration; avoids any pipe-buffer deadlock).
        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        // Close source write end → relay's read returns EOF → break.
        drop(source_write);

        let wait_result = unsafe { WaitForSingleObject(relay_thread.get(), 5000) };
        assert_eq!(
            wait_result, WAIT_OBJECT_0.0 as u32,
            "Relay did not exit on read EOF"
        );

        drop(dest_write);
        let _ = reader.join();
    }

    #[test]
    fn test_pipe_relay_with_stop_copies_data_before_exit() {
        // Stop event never signalled; data is written; verify it is copied.
        let (source_read, source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();
        let stop_event = create_test_stop_event();

        let params = PipeRelayWithStopParams {
            h_read: source_read.get(),
            h_write: duplicate_handle(dest_write.get()).unwrap(),
            h_stop_event: duplicate_handle(stop_event.get()).unwrap(),
        };
        let relay_thread = unsafe { create_relay_thread_with_stop(params).unwrap() };

        // Concurrent reader to avoid FlushFileBuffers deadlock.
        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        let test_data = b"hello via stop-aware relay";
        let mut bytes_written = 0u32;
        unsafe {
            WriteFile(
                source_write.get(),
                test_data.as_ptr().cast(),
                test_data.len() as u32,
                &mut bytes_written,
                std::ptr::null_mut(),
            )
            .unwrap();
        }
        drop(source_write); // EOF → relay exits.

        let wait_result = unsafe { WaitForSingleObject(relay_thread.get(), 5000) };
        assert_eq!(wait_result, WAIT_OBJECT_0.0 as u32);

        drop(dest_write);
        let output = reader.join().unwrap();
        assert_eq!(output, "hello via stop-aware relay");
    }

    /// The relay writes to its own duplicate, so releasing the caller's
    /// destination handle mid-relay does not break the copy.
    ///
    /// `RelayScope` closes the session process's pipe handles unconditionally,
    /// including the stdin end this relay writes to, while this relay may still
    /// be running. Borrowing that handle would leave the relay writing to a
    /// closed — and possibly reissued — value.
    #[test]
    fn the_stop_relay_writes_to_a_duplicate_of_the_destination_handle() {
        let (source_read, source_write) = create_test_pipes();
        let (mut dest_read, dest_write) = create_test_pipes();
        let stop_event = create_test_stop_event();

        let params = PipeRelayWithStopParams {
            h_read: source_read.get(),
            h_write: duplicate_handle(dest_write.get()).unwrap(),
            h_stop_event: duplicate_handle(stop_event.get()).unwrap(),
        };
        let relay_thread = unsafe { create_relay_thread_with_stop(params).unwrap() };

        // What `process.Close()` does to the agent's stdin end while the relay
        // is live. The relay's duplicate is now the only write handle, so its
        // own exit is what closes the pipe.
        drop(dest_write);

        let dest_send = SendOwnedHandle::take(&mut dest_read);
        let reader = std::thread::spawn(move || read_from_pipe(dest_send.get()));

        let test_data = b"written after the caller's handle closed";
        let mut bytes_written = 0u32;
        unsafe {
            WriteFile(
                source_write.get(),
                test_data.as_ptr().cast(),
                test_data.len() as u32,
                &mut bytes_written,
                std::ptr::null_mut(),
            )
            .unwrap();
        }
        drop(source_write); // EOF → relay exits, freeing its duplicate.

        assert_eq!(
            unsafe { WaitForSingleObject(relay_thread.get(), 5000) },
            WAIT_OBJECT_0.0 as u32,
            "the relay should exit on source EOF"
        );

        assert_eq!(
            reader.join().unwrap(),
            "written after the caller's handle closed"
        );
    }

    // Note: a "signal-stop-mid-data" test using anonymous pipes is not viable —
    // anonymous pipe handles appear always-signalled to WaitForMultipleObjects,
    // so once the relay returns from the wait into ReadFile, the stop event
    // cannot interrupt the blocked read. The intended production usage is with
    // a console input handle (or other waitable handle) where signal state
    // accurately reflects data-available. The "stop-event-only" path
    // (test_pipe_relay_with_stop_exits_on_stop_event) and the "EOF-after-data"
    // path (test_pipe_relay_with_stop_copies_data_before_exit) together cover
    // the invariants that matter for the production case.

    #[test]
    fn test_pipe_relay_with_stop_exits_on_invalid_handle() {
        // Defensive path: pass a default (invalid) HANDLE for h_read.
        // WaitForMultipleObjects returns WAIT_FAILED → relay loop breaks →
        // thread exits cleanly. No panic, no hang.
        let (_, dest_write) = create_test_pipes();
        let stop_event = create_test_stop_event();

        let params = PipeRelayWithStopParams {
            h_read: HANDLE::default(), // invalid — not a kernel handle
            h_write: duplicate_handle(dest_write.get()).unwrap(),
            h_stop_event: duplicate_handle(stop_event.get()).unwrap(),
        };
        let relay_thread = unsafe { create_relay_thread_with_stop(params).unwrap() };

        let wait_result = unsafe { WaitForSingleObject(relay_thread.get(), 5000) };
        assert_eq!(
            wait_result, WAIT_OBJECT_0.0 as u32,
            "Relay did not exit on invalid h_read"
        );
    }
}
