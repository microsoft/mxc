// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{BorrowedHandle, FromRawHandle, OwnedHandle as StdOwnedHandle};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::mxc_common::error::WxcError;
use crate::mxc_common::sandbox_process::StreamCloser;
use crate::mxc_common::string_util;

use windows::core::PCWSTR;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Foundation::{
    CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
};
use windows::Win32::Security::{PSID, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{GetFileType, ReadFile, WriteFile, FILE_TYPE_PIPE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_NAME_FORMAT,
};
use windows::Win32::System::IO::CancelIoEx;
use windows_core::BOOL;

/// Resolve the loaded module containing `address`.
///
/// Library consumers cannot use [`std::env::current_exe`] to locate native
/// sidecars: a framework-dependent .NET application may load `mxc_ffi.dll`
/// directly from its NuGet runtime-asset directory while `current_exe` points
/// at `dotnet.exe` or the managed application host.
pub fn module_path_for_address(address: *const ()) -> Result<PathBuf, String> {
    let mut module = HMODULE::default();
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            PCWSTR(address.cast()),
            &mut module,
        )
    }
    .map_err(|error| format!("failed to locate the loaded module: {error}"))?;

    let mut path = vec![0u16; 32_768];
    let len = unsafe { GetModuleFileNameW(Some(module), &mut path) } as usize;
    if len == 0 {
        return Err(format!(
            "failed to resolve the loaded module path: {}",
            windows::core::Error::from_thread()
        ));
    }
    if len >= path.len() {
        return Err("the loaded module path exceeds the Windows path limit".to_string());
    }
    path.truncate(len);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&path)))
}

/// Return the direct parent recorded for the current process.
pub(crate) fn parent_process_id() -> windows::core::Result<u32> {
    // SAFETY: The snapshot needs no input pointers and is owned until enumeration completes.
    let snapshot = OwnedHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: The snapshot is live and entry has the required size and writable storage.
    unsafe { Process32FirstW(snapshot.get(), &mut entry) }?;
    loop {
        if entry.th32ProcessID == std::process::id() {
            return Ok(entry.th32ParentProcessID);
        }
        // SAFETY: The snapshot and entry remain valid for the entire enumeration.
        unsafe { Process32NextW(snapshot.get(), &mut entry) }?;
    }
}

/// Query an image path without opening another process or taking ownership of its handle.
pub(crate) fn process_image_path(process: HANDLE) -> windows::core::Result<PathBuf> {
    let mut path = vec![0u16; 32_768];
    let mut length = path.len() as u32;
    // SAFETY: Callers keep the process handle live; path is writable for length UTF-16 units.
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(path.as_mut_ptr()),
            &mut length,
        )
    }?;
    path.truncate(length as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&path)))
}

/// A readable end of an anonymous pipe (e.g. the child's stdout/stderr),
/// owning the handle and closing it on drop. Implements [`std::io::Read`]
/// via `ReadFile`; a broken pipe (all write ends closed) reads as EOF.
/// `Send` so it can be handed to a reader thread.
pub struct PipeReader(SendOwnedHandle);

impl PipeReader {
    /// Take ownership of `handle` (invalidating the source `OwnedHandle`).
    pub fn new(mut handle: OwnedHandle) -> Self {
        Self(SendOwnedHandle::take(&mut handle))
    }

    pub fn try_clone_owned_handle(&self) -> std::io::Result<StdOwnedHandle> {
        self.0.try_clone_owned_handle()
    }
}

impl std::io::Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows::Win32::Foundation::ERROR_BROKEN_PIPE;
        let mut read: u32 = 0;
        // SAFETY: `self.0` owns a valid pipe handle for the lifetime of this
        // `PipeReader`; `buf`/`read` are valid local out-params for the call.
        match unsafe { ReadFile(self.0.get(), Some(buf), Some(&mut read), None) } {
            Ok(()) => Ok(read as usize),
            // Write ends all closed: normal end-of-stream, report EOF.
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => Ok(0),
            Err(e) => Err(std::io::Error::other(e)),
        }
    }
}

/// Cancellation state shared between an [`InterruptiblePipeReader`] and its
/// [`PipeReadCanceller`]s. Owns the pipe handle — closed only when the **last**
/// reference drops, so a canceller's `CancelIoEx` can never race a closed (and
/// possibly reused) handle — plus the [`ReadGate`] the reader and cancellers
/// hand off through.
struct CancelablePipe {
    handle: SendOwnedHandle,
    gate: Mutex<ReadGate>,
}

/// Reader/canceller handshake, guarded by [`CancelablePipe::gate`].
///
/// `CancelIoEx` is *edge-triggered*: it aborts only I/O already pending when it
/// is called. A bare `cancelled` flag + a single `CancelIoEx` therefore has a
/// lost-wakeup race — a `close` landing between a read's flag check and its
/// `ReadFile` entering the kernel cancels nothing and never retries, parking the
/// read until real EOF. The mutex closes that race by ordering "a read is
/// starting" against "cancel requested": a racing `close` either sees the read
/// has not started (and the read then observes `cancelled`) or sees `reading`
/// and keeps issuing `CancelIoEx` until the read is aborted.
#[derive(Default)]
struct ReadGate {
    /// Set once `close` has been called; a read observing it returns EOF instead
    /// of issuing (or while abandoning) a `ReadFile`.
    cancelled: bool,
    /// True while a read is in — or about to enter — its blocking `ReadFile`, so
    /// `close` knows to keep issuing `CancelIoEx` until that read is aborted.
    reading: bool,
}

impl CancelablePipe {
    /// Lock the gate, tolerating a poisoned mutex (the guarded data is two
    /// bools with no broken invariant on panic).
    fn lock(&self) -> std::sync::MutexGuard<'_, ReadGate> {
        self.gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

// SAFETY: the only non-`Sync` field is a process-global Windows HANDLE whose
// value is copied for `ReadFile` / `CancelIoEx`; issuing `CancelIoEx` from one
// thread to abort a `ReadFile` blocked on another is the documented, supported
// way to interrupt synchronous pipe I/O, and the reader/canceller handshake is
// serialised by `gate`. So sharing `&CancelablePipe` across threads is sound.
unsafe impl Sync for CancelablePipe {}

/// A readable pipe end (e.g. the child's stdout/stderr) whose blocking
/// `ReadFile` can be cancelled out-of-band via a [`PipeReadCanceller`] —
/// reporting EOF — without closing the child or its other streams. A broken
/// pipe (all write ends closed) still reads as EOF as usual. `Send` so it can
/// be handed to a reader thread. Single-reader: at most one thread may `read` it
/// at a time (any number of cancellers may fire concurrently).
/// Empty pipe messages are skipped rather than reported as EOF.
///
/// Cancelling can discard data that a read has received but has not yet returned
/// to the caller. When collecting remaining output, allow it to drain before
/// cancelling at the timeout.
pub struct InterruptiblePipeReader(Arc<CancelablePipe>);

impl InterruptiblePipeReader {
    /// Take ownership of `handle` (invalidating the source `OwnedHandle`).
    pub fn new(mut handle: OwnedHandle) -> Self {
        Self(Arc::new(CancelablePipe {
            handle: SendOwnedHandle::take(&mut handle),
            gate: Mutex::new(ReadGate::default()),
        }))
    }

    /// Mint a closer that EOFs this reader's `read` on demand. Several closers
    /// may be minted; they share one cancellation state. The closer holds only a
    /// [`Weak`] reference, so it never keeps the read handle open past this
    /// reader's lifetime.
    pub fn canceller(&self) -> PipeReadCanceller {
        PipeReadCanceller(Arc::downgrade(&self.0))
    }

    /// Whether cancellation has been requested for this reader.
    #[cfg(feature = "isolation_session")]
    pub(crate) fn was_cancelled(&self) -> bool {
        self.0.lock().cancelled
    }

    pub fn try_clone_owned_handle(&self) -> std::io::Result<StdOwnedHandle> {
        self.0.handle.try_clone_owned_handle()
    }
}

impl std::io::Read for InterruptiblePipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_OPERATION_ABORTED};
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            // Announce the read under the gate: a `close` that already fired makes us
            // EOF without touching the pipe; otherwise mark `reading` so a `close`
            // racing us keeps issuing `CancelIoEx` until our `ReadFile` is aborted.
            {
                let mut gate = self.0.lock();
                if gate.cancelled {
                    return Ok(0);
                }
                gate.reading = true;
            }
            let mut read: u32 = 0;
            // SAFETY: the `Arc` keeps the pipe handle valid for this call;
            // `buf`/`read` are valid local out-params.
            let result = unsafe { ReadFile(self.0.handle.get(), Some(buf), Some(&mut read), None) };
            let cancelled = {
                let mut gate = self.0.lock();
                gate.reading = false;
                gate.cancelled
            };
            // If `close` fired while this read was in flight, drop any
            // completed-but-undelivered chunk and report EOF — matching the Unix
            // reader, which never delivers data once cancelled.
            if cancelled {
                return Ok(0);
            }
            return match result {
                Ok(()) => {
                    // A successful empty pipe read is an empty write, not EOF.
                    // SAFETY: the Arc still owns the handle during the type query.
                    if read == 0 && unsafe { GetFileType(self.0.handle.get()) } == FILE_TYPE_PIPE {
                        continue;
                    }
                    Ok(read as usize)
                }
                // Write ends all closed: normal end-of-stream, report EOF.
                Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => Ok(0),
                // A canceller's `CancelIoEx` aborted this read: report EOF.
                Err(e) if e.code() == ERROR_OPERATION_ABORTED.to_hresult() => Ok(0),
                Err(e) => Err(std::io::Error::other(e)),
            };
        }
    }
}

/// A [`StreamCloser`] for an [`InterruptiblePipeReader`]. Cloneable and
/// `Send + Sync` so a watchdog thread can hold and fire it; all clones share
/// one cancellation state and [`close`](StreamCloser::close) is idempotent.
/// Holds a [`Weak`] reference so a stored canceller never keeps the reader's
/// data-pipe handle open after the reader is dropped.
#[derive(Clone)]
pub struct PipeReadCanceller(Weak<CancelablePipe>);

impl StreamCloser for PipeReadCanceller {
    fn close(&self) {
        // Upgrade to a temporary strong ref for the duration of the cancel. If
        // the reader has already been dropped there is nothing to cancel (and
        // its handle is already closed), so this is a no-op.
        let Some(pipe) = self.0.upgrade() else {
            return;
        };
        // Mark cancelled once (so reads short-circuit to EOF), then abort an
        // in-flight read. Because `CancelIoEx` is edge-triggered, retry while a
        // read is in its announce→`ReadFile` window (`reading == true`): the next
        // iteration catches the `ReadFile` once it enters the kernel. The reader
        // clears `reading` when its `ReadFile` returns (aborted or with data),
        // which bounds the loop; if no read is in progress it exits at once.
        {
            let mut gate = pipe.lock();
            if gate.cancelled {
                return;
            }
            gate.cancelled = true;
        }
        loop {
            // SAFETY: the upgraded `Arc` keeps the handle valid; `CancelIoEx`
            // with a null overlapped aborts all outstanding synchronous I/O on
            // it. Ignore the result — a benign no-op (ERROR_NOT_FOUND) when none
            // is pending.
            unsafe {
                let _ = CancelIoEx(pipe.handle.get(), None);
            }
            if !pipe.lock().reading {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// A writable end of an anonymous pipe (e.g. the child's stdin), owning the
/// handle and closing it on drop (which sends EOF to the child). Implements
/// [`std::io::Write`] via `WriteFile`. `Send`.
pub struct PipeWriter(SendOwnedHandle);

impl PipeWriter {
    /// Take ownership of `handle` (invalidating the source `OwnedHandle`).
    pub fn new(mut handle: OwnedHandle) -> Self {
        Self(SendOwnedHandle::take(&mut handle))
    }

    pub fn try_clone_owned_handle(&self) -> std::io::Result<StdOwnedHandle> {
        self.0.try_clone_owned_handle()
    }
}

impl std::io::Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use windows::Win32::Foundation::ERROR_BROKEN_PIPE;
        let mut written: u32 = 0;
        // SAFETY: `self.0` owns a valid pipe handle for the lifetime of this
        // `PipeWriter`; `buf`/`written` are valid local params for the call.
        match unsafe { WriteFile(self.0.get(), Some(buf), Some(&mut written), None) } {
            Ok(()) => Ok(written as usize),
            // The read end is gone (child exited / closed its stdin): surface the
            // standard `BrokenPipe` kind so callers' graceful handling fires
            // instead of an opaque OS error.
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
            Err(e) => Err(std::io::Error::other(e)),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Anonymous pipes are not buffered on the writer side.
        Ok(())
    }
}

/// A pipe write end that a [`PipeWriteCanceller`] can close while a write to it
/// is blocked.
pub struct InterruptiblePipeWriter(Arc<CancelableWritePipe>);

/// Closes an [`InterruptiblePipeWriter`] on demand.
#[derive(Clone)]
pub struct PipeWriteCanceller(Arc<CancelableWritePipe>);

struct CancelableWritePipe {
    gate: Mutex<WriteGate>,
    write_done: std::sync::Condvar,
}

#[derive(Default)]
struct WriteGate {
    /// `None` once closed; a write holds its own clone, so a cancelled write
    /// returns before the handle closes.
    pipe: Option<Arc<std::fs::File>>,

    writing: bool,
}

/// How long [`PipeWriteCanceller::close`] keeps cancelling a write that has not
/// returned before leaving the writer to close the handle once it does.
const CLOSE_WRITE_WAIT: Duration = Duration::from_secs(5);

impl CancelableWritePipe {
    fn lock(&self) -> std::sync::MutexGuard<'_, WriteGate> {
        self.gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn close(&self) {
        let mut gate = self.lock();
        let Some(pipe) = gate.pipe.take() else {
            return;
        };
        let handle = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&*pipe));
        let deadline = std::time::Instant::now() + CLOSE_WRITE_WAIT;
        while gate.writing {
            let now = std::time::Instant::now();
            if now >= deadline {
                return;
            }
            // SAFETY: `pipe` keeps the handle open for this call; cancelling
            // another thread's synchronous write on it is supported.
            unsafe {
                let _ = CancelIoEx(handle, None);
            }

            // A cancellation issued before the write reaches the kernel finds
            // nothing to cancel, so it is repeated until the write returns.
            gate = self
                .write_done
                .wait_timeout(gate, Duration::from_millis(10).min(deadline - now))
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }
}

impl InterruptiblePipeWriter {
    pub fn new(pipe: std::fs::File) -> Self {
        Self(Arc::new(CancelableWritePipe {
            gate: Mutex::new(WriteGate {
                pipe: Some(Arc::new(pipe)),
                writing: false,
            }),
            write_done: std::sync::Condvar::new(),
        }))
    }

    pub fn canceller(&self) -> PipeWriteCanceller {
        PipeWriteCanceller(Arc::clone(&self.0))
    }
}

impl std::io::Write for InterruptiblePipeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let pipe = {
            let mut gate = self.0.lock();
            let Some(pipe) = gate.pipe.clone() else {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            };
            gate.writing = true;
            pipe
        };
        let written = std::io::Write::write(&mut &*pipe, buf);
        let closed = {
            let mut gate = self.0.lock();
            gate.writing = false;
            self.0.write_done.notify_all();
            gate.pipe.is_none()
        };
        if closed {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        written
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for InterruptiblePipeWriter {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl StreamCloser for PipeWriteCanceller {
    fn close(&self) {
        self.0.close();
    }
}

const BUFFER_SIZE: u32 = 4096;
const MAX_OUTPUT_CHARS: usize = 1024 * 1024;

pub(crate) fn duplicate_thread_token() -> windows::core::Result<Option<SendOwnedHandle>> {
    use windows::Win32::Foundation::ERROR_NO_TOKEN;
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenImpersonation, TOKEN_DUPLICATE,
        TOKEN_IMPERSONATE,
    };
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    let mut token = HANDLE::default();

    // SAFETY: token is a writable handle slot for the current thread.
    match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_DUPLICATE, true, &mut token) } {
        Ok(()) => {}
        Err(error) if error.code() == ERROR_NO_TOKEN.to_hresult() => return Ok(None),
        Err(error) => return Err(error),
    }
    let token = OwnedHandle::new(token);
    let mut duplicate = HANDLE::default();

    // SAFETY: token is live and duplicate is a writable handle slot.
    unsafe {
        DuplicateTokenEx(
            token.get(),
            TOKEN_IMPERSONATE,
            None,
            SecurityImpersonation,
            TokenImpersonation,
            &mut duplicate,
        )
    }?;
    let mut duplicate = OwnedHandle::new(duplicate);
    Ok(Some(SendOwnedHandle::take(&mut duplicate)))
}

/// Thread-safe owned handle wrapper that transfers HANDLE ownership across thread boundaries.
/// After construction the source `OwnedHandle` is invalidated, and this wrapper is
/// responsible for closing the handle on drop.
///
/// SAFETY: Windows HANDLEs are process-wide and safe to use from any thread.
pub struct SendOwnedHandle(isize);
unsafe impl Send for SendOwnedHandle {}

impl SendOwnedHandle {
    /// Takes ownership of the handle from an `OwnedHandle`.
    /// The original `OwnedHandle` is invalidated and will not close the handle.
    pub fn take(handle: &mut OwnedHandle) -> Self {
        Self(handle.take().0 as isize)
    }

    pub fn get(&self) -> HANDLE {
        HANDLE(self.0 as *mut core::ffi::c_void)
    }

    fn try_clone_owned_handle(&self) -> std::io::Result<StdOwnedHandle> {
        // SAFETY: this wrapper owns a valid process-wide handle for the
        // duration of the borrow; `try_clone_to_owned` duplicates it.
        let borrowed = unsafe { BorrowedHandle::borrow_raw(self.get().0) };
        borrowed.try_clone_to_owned()
    }
}

impl Drop for SendOwnedHandle {
    fn drop(&mut self) {
        let h = HANDLE(self.0 as *mut core::ffi::c_void);
        if !h.is_invalid() && h != HANDLE::default() {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
}

/// RAII wrapper for a Windows HANDLE that calls CloseHandle on drop.
pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub fn new(h: HANDLE) -> Self {
        Self(h)
    }

    pub fn get(&self) -> HANDLE {
        self.0
    }

    pub fn take(&mut self) -> HANDLE {
        let h = self.0;
        self.0 = HANDLE::default();
        h
    }

    pub fn is_valid(&self) -> bool {
        !self.0.is_invalid() && self.0 != HANDLE::default()
    }

    /// Transfer this handle into the standard library's owning wrapper.
    pub fn try_into_std_owned_handle(mut self) -> std::io::Result<StdOwnedHandle> {
        if !self.is_valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot transfer an invalid Windows handle",
            ));
        }
        let raw = self.take().0;
        // SAFETY: `self` owned this valid handle and was invalidated by
        // `take`, so the returned wrapper becomes its sole owner.
        Ok(unsafe { StdOwnedHandle::from_raw_handle(raw) })
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Read all data from a pipe as UTF-8 text, capped at 1MB of characters.
pub fn read_from_pipe(pipe: HANDLE) -> String {
    let mut result = String::with_capacity(BUFFER_SIZE as usize);
    let mut char_count: usize = 0;
    let mut buffer = [0u8; BUFFER_SIZE as usize];
    loop {
        let mut bytes_read = 0u32;
        let ok = unsafe { ReadFile(pipe, Some(&mut buffer), Some(&mut bytes_read), None) };
        if ok.is_err() || bytes_read == 0 {
            break;
        }
        let chunk = String::from_utf8_lossy(&buffer[..bytes_read as usize]);
        let remaining = MAX_OUTPUT_CHARS.saturating_sub(char_count);
        if remaining == 0 {
            break;
        }
        let chunk_char_count = chunk.chars().count();
        if chunk_char_count > remaining {
            // Take only up to `remaining` chars
            let truncated: String = chunk.chars().take(remaining).collect();
            result.push_str(&truncated);
            break;
        }
        result.push_str(&chunk);
        char_count += chunk_char_count;
    }
    result
}

fn inheritable_pipe_attributes() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        bInheritHandle: BOOL::from(true),
        lpSecurityDescriptor: std::ptr::null_mut(),
    }
}

/// Like [`create_std_pipes`], but the non-inherited end supports overlapped I/O.
pub(crate) fn create_overlapped_std_pipes(
    host_reads: bool,
) -> Result<(OwnedHandle, OwnedHandle), WxcError> {
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
        PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
    };
    use windows::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let name = string_util::to_wide(&format!(r"\\.\pipe\mxc-stdio-{}", uuid::Uuid::new_v4()));
    let (direction, access) = if host_reads {
        (
            PIPE_ACCESS_INBOUND,
            GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0,
        )
    } else {
        // SetNamedPipeHandleState requires attribute writes on a read-only client.
        (
            PIPE_ACCESS_OUTBOUND,
            GENERIC_READ.0 | FILE_WRITE_ATTRIBUTES.0,
        )
    };
    // SAFETY: name is NUL-terminated and live for both calls. The sole server
    // instance is non-inheritable; a competing open makes our client open fail.
    let server = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            direction | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            None,
        )
    };
    if server.is_invalid() {
        return Err(WxcError::Process(format!(
            "CreateNamedPipeW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let host = OwnedHandle::new(server);
    let sa = inheritable_pipe_attributes();
    // SAFETY: sa and name remain valid through the synchronous open. Opening
    // the client connects the pair before either handle leaves this function.
    let child = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            Default::default(),
            None,
        )
    }
    .map(OwnedHandle::new)
    .map_err(|error| WxcError::Process(format!("opening child pipe failed: {error}")))?;
    Ok(if host_reads {
        (host, child)
    } else {
        (child, host)
    })
}

/// Create a pair of pipe handles (read, write) with appropriate inheritance.
/// If `no_inherit_read` is true, the read end is made non-inheritable;
/// otherwise the write end is made non-inheritable.
pub fn create_std_pipes(no_inherit_read: bool) -> Result<(OwnedHandle, OwnedHandle), WxcError> {
    let sa = inheritable_pipe_attributes();
    let mut h_read = HANDLE::default();
    let mut h_write = HANDLE::default();

    unsafe {
        CreatePipe(&mut h_read, &mut h_write, Some(&sa), 0)
            .map_err(|_| WxcError::Process("Failed to create pipe".into()))?;

        let h_dup = if no_inherit_read { h_read } else { h_write };
        SetHandleInformation(h_dup, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)).map_err(|_| {
            let _ = CloseHandle(h_read);
            let _ = CloseHandle(h_write);
            WxcError::Process("Failed to set handle information on pipe".into())
        })?;
    }

    Ok((OwnedHandle::new(h_read), OwnedHandle::new(h_write)))
}

/// Create an anonymous pipe whose read and write ends are both non-inheritable.
///
/// This is intended for in-process adapters where neither endpoint should leak
/// into subsequently spawned children.
pub fn create_local_pipe() -> Result<(OwnedHandle, OwnedHandle), WxcError> {
    let mut h_read = HANDLE::default();
    let mut h_write = HANDLE::default();

    // SAFETY: both output pointers are valid local variables. Passing no
    // security attributes creates non-inheritable handles.
    unsafe {
        CreatePipe(&mut h_read, &mut h_write, None, 0)
            .map_err(|error| WxcError::Process(format!("Failed to create local pipe: {error}")))?;
    }

    Ok((OwnedHandle::new(h_read), OwnedHandle::new(h_write)))
}

/// Remove a specific Python "Failed to find real location of ..." line from stderr.
pub fn suppress_python_location_error(stderr: &mut String) {
    let needle = "Failed to find real location of ";
    if let Some(pos) = stderr.find(needle) {
        if let Some(nl) = stderr[pos..].find('\n') {
            stderr.replace_range(pos..pos + nl + 1, "");
        } else {
            stderr.truncate(pos);
        }
    }
}

// ── Captured-output process execution ──────────────────────────────────────

/// Result of running a process with captured stdout/stderr.
#[derive(Debug)]
pub struct CapturedOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Run an external process and capture its stdout/stderr into strings.
/// Uses reader threads to avoid pipe deadlocks, with a configurable timeout.
///
/// `application_name`, when `Some`, is passed verbatim as
/// `lpApplicationName` to `CreateProcessW`. This **disables Windows'
/// executable search order** — the OS will load exactly the binary
/// named, with no fallback to the loader's directory, the CWD, the
/// system directories, or `PATH`. Callers that have an authoritative
/// absolute path should pass it here to defeat executable-search-order
/// hijacking.
///
/// When `application_name` is `None`, the executable is resolved from
/// the first token of `command_line` according to the standard
/// `CreateProcessW` rules — vulnerable to search-order attacks if the
/// first token is a bare name.
///
/// This is used anywhere MXC needs to inspect process output rather than relay
/// it.
pub fn run_process_with_captured_output(
    application_name: Option<&str>,
    command_line: &str,
    timeout_ms: u32,
) -> Result<CapturedOutput, WxcError> {
    use windows::Win32::System::Threading::{
        CreateProcessW, GetExitCodeProcess, TerminateProcess, CREATE_NO_WINDOW,
        PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
    };
    use windows_core::{PCWSTR, PWSTR};

    // Create pipes (stdin not connected to anything — child gets EOF)
    let (_stdin_read, _stdin_write) =
        create_std_pipes(false).map_err(|e| WxcError::Process(format!("stdin pipe: {}", e)))?;
    let (mut stdout_read, stdout_write) =
        create_std_pipes(true).map_err(|e| WxcError::Process(format!("stdout pipe: {}", e)))?;
    let (mut stderr_read, stderr_write) =
        create_std_pipes(true).map_err(|e| WxcError::Process(format!("stderr pipe: {}", e)))?;

    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: _stdin_read.get(),
        hStdOutput: stdout_write.get(),
        hStdError: stderr_write.get(),
        ..Default::default()
    };

    let mut cmd_wide = string_util::to_wide(command_line);
    // When `application_name` is `Some`, keep the wide buffer alive for
    // the duration of the `CreateProcessW` call so the `PCWSTR` we pass
    // remains valid.
    let app_wide: Option<Vec<u16>> = application_name.map(string_util::to_wide);
    let app_pcwstr: PCWSTR = match app_wide.as_ref() {
        Some(w) => PCWSTR(w.as_ptr()),
        None => PCWSTR::null(),
    };
    let mut pi = PROCESS_INFORMATION::default();

    unsafe {
        CreateProcessW(
            app_pcwstr,
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
        .map_err(|e| WxcError::Process(format!("CreateProcessW failed: {}", e)))?;
    }

    // Close child-side handles in the parent
    drop(_stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    let process_handle = OwnedHandle::new(pi.hProcess);
    let _thread_handle = OwnedHandle::new(pi.hThread);

    // Spawn reader threads (using std::thread — we only need JoinHandle here)
    let stdout_send = SendOwnedHandle::take(&mut stdout_read);
    let stderr_send = SendOwnedHandle::take(&mut stderr_read);

    let stdout_thread = std::thread::spawn(move || read_from_pipe(stdout_send.get()));
    let stderr_thread = std::thread::spawn(move || read_from_pipe(stderr_send.get()));

    // Wait for process with timeout
    let wait_result = unsafe { WaitForSingleObject(process_handle.get(), timeout_ms) };

    if wait_result != WAIT_OBJECT_0 {
        unsafe {
            let _ = TerminateProcess(process_handle.get(), 1);
            // Wait for the OS to confirm the process is gone
            let _ = WaitForSingleObject(process_handle.get(), u32::MAX);
        }
        let _ = stdout_thread.join();
        let _ = stderr_thread.join();
        return Err(WxcError::Process("Process timed out".into()));
    }

    // Give reader threads a grace period (2s) to finish draining
    // We can't use WaitForMultipleObjects here since these are std::thread,
    // so just join with a reasonable expectation they'll finish quickly.
    let stdout_output = stdout_thread.join().unwrap_or_default();
    let stderr_output = stderr_thread.join().unwrap_or_default();

    let mut exit_code: u32 = 0;
    unsafe {
        GetExitCodeProcess(process_handle.get(), &mut exit_code)
            .map_err(|_| WxcError::Process("GetExitCodeProcess failed".into()))?;
    }

    Ok(CapturedOutput {
        stdout: stdout_output,
        stderr: stderr_output,
        exit_code: exit_code as i32,
    })
}

// ── Capability SID helpers ────────────────────────────────────────────────

/// A `SID_AND_ATTRIBUTES`-compatible struct for building capability arrays
/// and loopback exemption lists.
///
/// Using a manual struct avoids issues with conditional availability of
/// `windows::Win32::Security::SID_AND_ATTRIBUTES`.
#[repr(C)]
pub struct SidAndAttributes {
    pub sid: PSID,
    pub attributes: u32,
}

// ── Sibling binary resolution ─────────────────────────────────────────────

/// Return the directory containing the current executable.
pub fn exe_dir() -> Result<PathBuf, WxcError> {
    let exe = std::env::current_exe()
        .map_err(|e| WxcError::Process(format!("cannot determine exe path: {}", e)))?;
    exe.parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| WxcError::Process("exe has no parent directory".to_string()))
}

/// Locate a sibling executable next to the current exe.
///
/// Returns the full path if the binary exists, or an error describing
/// where it was expected.
pub fn resolve_sibling_binary(name: &str) -> Result<PathBuf, WxcError> {
    let dir = exe_dir()?;
    let path = dir.join(name);
    if path.exists() {
        Ok(path)
    } else {
        Err(WxcError::Process(format!(
            "{} not found at {}",
            name,
            path.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Storage::FileSystem::WriteFile;

    #[test]
    fn module_path_for_address_finds_the_containing_binary() {
        let path = module_path_for_address(
            module_path_for_address_finds_the_containing_binary as *const (),
        )
        .unwrap();
        assert!(
            path.is_file(),
            "resolved module does not exist: {}",
            path.display()
        );
    }

    #[test]
    fn test_captured_output_stdout() {
        let output =
            run_process_with_captured_output(None, "cmd.exe /c echo hello world", 10000).unwrap();
        assert!(output.stdout.trim().contains("hello world"));
        assert_eq!(output.exit_code, 0);
    }

    #[test]
    fn test_captured_output_stderr() {
        let output =
            run_process_with_captured_output(None, "cmd.exe /c echo error_msg 1>&2", 10000)
                .unwrap();
        assert!(output.stderr.trim().contains("error_msg"));
    }

    #[test]
    fn test_captured_output_exit_code() {
        let output = run_process_with_captured_output(None, "cmd.exe /c exit 42", 10000).unwrap();
        assert_eq!(output.exit_code, 42);
    }

    #[test]
    fn test_captured_output_timeout() {
        // Use a very short timeout with a command that sleeps
        let result = run_process_with_captured_output(None, "cmd.exe /c ping -n 10 127.0.0.1", 500);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("timed out"));
    }

    #[test]
    fn test_read_from_pipe_basic() -> Result<(), Box<dyn std::error::Error>> {
        let (mut read_handle, write_handle) = create_local_pipe()?;
        let test_msg = b"test pipe content";
        let mut bytes_written = 0u32;
        unsafe {
            WriteFile(
                write_handle.get(),
                Some(test_msg),
                Some(&mut bytes_written),
                None,
            )?;
        }
        drop(write_handle);
        let output = read_from_pipe(read_handle.take());
        assert_eq!(output, "test pipe content");
        Ok(())
    }

    #[test]
    fn test_create_std_pipes_no_inherit_read() {
        use windows::Win32::Foundation::GetHandleInformation;

        let (read_handle, write_handle) = create_std_pipes(true).unwrap();
        let mut read_flags = 0u32;
        let mut write_flags = 0u32;
        unsafe {
            GetHandleInformation(read_handle.get(), &mut read_flags).unwrap();
            GetHandleInformation(write_handle.get(), &mut write_flags).unwrap();
        }
        // no_inherit_read=true: read end should NOT be inheritable, write end SHOULD be
        assert_eq!(
            read_flags & HANDLE_FLAG_INHERIT.0,
            0,
            "read end should be non-inheritable"
        );
        assert_ne!(
            write_flags & HANDLE_FLAG_INHERIT.0,
            0,
            "write end should be inheritable"
        );
    }

    #[test]
    fn test_create_std_pipes_no_inherit_write() {
        use windows::Win32::Foundation::GetHandleInformation;

        let (read_handle, write_handle) = create_std_pipes(false).unwrap();
        let mut read_flags = 0u32;
        let mut write_flags = 0u32;
        unsafe {
            GetHandleInformation(read_handle.get(), &mut read_flags).unwrap();
            GetHandleInformation(write_handle.get(), &mut write_flags).unwrap();
        }
        // no_inherit_read=false: read end SHOULD be inheritable, write end should NOT be
        assert_ne!(
            read_flags & HANDLE_FLAG_INHERIT.0,
            0,
            "read end should be inheritable"
        );
        assert_eq!(
            write_flags & HANDLE_FLAG_INHERIT.0,
            0,
            "write end should be non-inheritable"
        );
    }

    #[test]
    fn test_create_local_pipe_is_not_inheritable() -> Result<(), Box<dyn std::error::Error>> {
        use windows::Win32::Foundation::GetHandleInformation;

        let (read_handle, write_handle) = create_local_pipe()?;
        let mut read_flags = 0u32;
        let mut write_flags = 0u32;
        unsafe {
            GetHandleInformation(read_handle.get(), &mut read_flags)?;
            GetHandleInformation(write_handle.get(), &mut write_flags)?;
        }
        assert_eq!(read_flags & HANDLE_FLAG_INHERIT.0, 0);
        assert_eq!(write_flags & HANDLE_FLAG_INHERIT.0, 0);
        Ok(())
    }

    #[test]
    fn test_suppress_python_location_error_removes_line() {
        let mut stderr =
            "Some output\nFailed to find real location of python.exe\nMore output".to_string();
        suppress_python_location_error(&mut stderr);
        assert_eq!(stderr, "Some output\nMore output");
    }

    #[test]
    fn test_suppress_python_location_error_no_match() {
        let mut stderr = "Normal error output".to_string();
        suppress_python_location_error(&mut stderr);
        assert_eq!(stderr, "Normal error output");
    }

    fn file_pipe() -> (std::fs::File, std::fs::File) {
        let (read, write) = create_local_pipe().expect("create pipe");
        (
            std::fs::File::from(read.try_into_std_owned_handle().unwrap()),
            std::fs::File::from(write.try_into_std_owned_handle().unwrap()),
        )
    }

    fn read_to_end_within(mut reader: std::fs::File) -> Vec<u8> {
        use std::io::Read;

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut received = Vec::new();
            let _ = reader.read_to_end(&mut received);
            let _ = done_tx.send(received);
        });
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the reader never saw end-of-file")
    }

    #[test]
    fn interruptible_writer_delivers_bytes_and_eof_on_drop() {
        use std::io::Write;

        let (reader, writer) = file_pipe();
        let mut writer = InterruptiblePipeWriter::new(writer);
        writer.write_all(b"through the pipe").unwrap();
        drop(writer);

        assert_eq!(read_to_end_within(reader), b"through the pipe");
    }

    #[test]
    fn closing_a_held_writer_gives_the_reader_eof_and_fails_later_writes() {
        use std::io::Write;

        let (reader, writer) = file_pipe();
        let mut writer = InterruptiblePipeWriter::new(writer);
        writer.write_all(b"before").unwrap();

        writer.canceller().close();

        assert_eq!(read_to_end_within(reader), b"before");
        let error = writer.write(b"after").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn closing_a_writer_blocked_on_a_full_pipe_abandons_the_write() {
        use std::io::{Read, Write};

        let (mut reader, writer) = file_pipe();
        let mut writer = InterruptiblePipeWriter::new(writer);
        let canceller = writer.canceller();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done_tx.send(writer.write_all(&vec![7; 8 * 1024 * 1024]));
        });
        let mut first = [0u8; 1];
        reader
            .read_exact(&mut first)
            .expect("the write has started");

        canceller.close();

        let Ok(result) = done_rx.recv_timeout(Duration::from_secs(10)) else {
            // Closing the read end unblocks the abandoned writer thread.
            drop(reader);
            panic!("closing the writer did not abandon the blocked write");
        };
        let error = result.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(read_to_end_within(reader).len() < 8 * 1024 * 1024);
    }
}
