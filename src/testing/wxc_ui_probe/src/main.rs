// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! In-sandbox UI mitigation probe.
//!
//! Reports `TAG=PASS` when the corresponding `JOB_OBJECT_UILIMIT_*` bit
//! (or Win32k mitigation) actually blocks the operation it documents,
//! `TAG=FAIL` when the operation succeeded, and an additional
//! `TAG=DIAG <reason>` line when the failure mode was unexpected.
//!
//! Critical: `user32.dll` is loaded at runtime via `LoadLibraryW` so the
//! Win32k syscall-disable mitigation does not kill this process at loader
//! resolution time. `kernel32` calls are safe to static-link.

use std::env;
use std::ffi::c_void;
use std::iter;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

mod services;

type Bool = i32;
type Dword = u32;
type Hwnd = *mut c_void;
type Hmodule = *mut c_void;
type Hglobal = *mut c_void;
type Hdesk = *mut c_void;
type Atom = u16;
type FarProc = *const c_void;
type LpcWstr = *const u16;
type LpVoid = *mut c_void;

/// Optional `--key=value` parameters supplied by the test harness on the
/// command line for probes that require host coordination (GLOBALATOMS,
/// HANDLES). When absent (e.g. a developer running the probe by hand) those
/// probes emit diagnostics instead of attempting the isolation checks.
#[derive(Debug, Default, Clone)]
struct ProbeArgs {
    /// Name of an atom the host planted in its session-global atom table.
    /// The contained probe must NOT be able to find it.
    host_name: Option<String>,
    /// Name of an atom the contained probe creates in its (private) atom
    /// table. The host must NOT be able to find it.
    guest_name: Option<String>,
    /// File the probe creates once `guest_name` has been added, signalling the
    /// host that it may check its own atom table.
    ready_file: Option<String>,
    /// File the host creates once it has finished checking, releasing the
    /// probe to delete its atom and exit.
    release_file: Option<String>,
    /// HWND (as an integer) of a window owned by the host process — i.e. a
    /// USER handle owned by a process *outside* the job. Under
    /// `JOB_OBJECT_UILIMIT_HANDLES` the contained probe must NOT be able to
    /// use it (e.g. query its owning thread/process).
    handle_hwnd: Option<usize>,
    /// The process id that owns `handle_hwnd` (the host process). If the probe
    /// can read the owner back via `GetWindowThreadProcessId` and it matches,
    /// the handle restriction failed.
    handle_pid: Option<u32>,
    clipboard_token: Option<String>,
    mouse_speed: Option<u32>,
    query_win32k: bool,
    /// File that receives the semaphore name once CreateSemaphoreA has returned
    /// a handle. Absent when the probe should exit after the calls.
    object_ready_file: Option<String>,
    /// File the host creates after it has tried to open that semaphore name.
    object_release_file: Option<String>,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: Point,
    private: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SecurityAttributes {
    n_length: Dword,
    lp_security_descriptor: LpVoid,
    b_inherit_handle: Bool,
}

/// `MOUSEINPUT` payload of `INPUT`. Retained as the largest union member so
/// the `INPUT` struct is sized correctly (`SendInput` validates `cbSize`); the
/// probe only ever fills the keyboard variant, so its fields are never read.
#[repr(C)]
#[derive(Default, Clone, Copy)]
#[allow(dead_code)]
struct MouseInput {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

/// `KEYBDINPUT` payload of `INPUT`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

/// Union of the `INPUT` payloads (sized by the largest member, `MOUSEINPUT`).
#[repr(C)]
union InputUnion {
    mi: MouseInput,
    ki: KeybdInput,
}

/// `INPUT` for `SendInput`.
#[repr(C)]
struct Input {
    input_type: u32,
    u: InputUnion,
}

/// `WNDCLASSEXW` for registering the probe's own transient window class. The
/// INJECTION probe creates and foregrounds its own top-level window so the
/// kernel's GPQ-foreground-accessible check (which precedes the injection job
/// limit and silently skips input when the foreground belongs to another
/// inaccessible process) passes and the injection limit is actually evaluated.
#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: *const c_void,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hmodule,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

const CF_UNICODETEXT: u32 = 13;
/// Text the read probe puts on the clipboard under test before reading it back.
const SEED_CLIPBOARD_TEXT: &str = "MXC_UI_PROBE_READ_SEED";
const GMEM_MOVEABLE: u32 = 0x0002;
const SPI_SETMOUSESPEED: u32 = 0x0071;
const EWX_LOGOFF: u32 = 0x00000000;
const EWX_FORCEIFHUNG: u32 = 0x00000010;
const DESKTOP_CREATEWINDOW: u32 = 0x0002;
const GENERIC_ALL: u32 = 0x10000000;
const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_KEYUP: u32 = 0x0002;
/// `VK_NONAME` — a reserved no-op virtual key. Injecting a lone key-up of it is
/// a real synthetic-input event with no side effect on any focused window.
const VK_NONAME: u16 = 0xFC;
/// `ERROR_ACCESS_DENIED` (Win32). The kernel's injection job-limit denial path
/// (`DoInputCheck` → `xxxSendInput`) sets this via `UserSetLastError` when it
/// blocks an injection, so a genuine INJECTION block is distinguishable from a
/// zero-insert caused by some unrelated condition.
const ERROR_ACCESS_DENIED: u32 = 5;
/// Window styles for the probe's own transient foreground window.
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const SW_SHOW: i32 = 5;
const PM_REMOVE: u32 = 0x0001;

extern "system" {
    fn LoadLibraryW(name: LpcWstr) -> Hmodule;
    fn GetProcAddress(module: Hmodule, name: *const u8) -> FarProc;
    fn GlobalAddAtomW(name: LpcWstr) -> Atom;
    fn GlobalFindAtomW(name: LpcWstr) -> Atom;
    fn GlobalDeleteAtom(atom: Atom) -> Atom;
    fn GlobalAlloc(flags: u32, bytes: usize) -> Hglobal;
    fn GlobalLock(memory: Hglobal) -> LpVoid;
    fn GlobalUnlock(memory: Hglobal) -> Bool;
    fn GlobalFree(memory: Hglobal) -> Hglobal;
    fn GetLastError() -> Dword;
    fn SetLastError(error: Dword);
    fn GetModuleHandleW(name: LpcWstr) -> Hmodule;
    fn GetCurrentProcessId() -> Dword;
    fn GetTickCount() -> Dword;
    fn CreatePipe(
        read: *mut *mut c_void,
        write: *mut *mut c_void,
        attributes: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn ReadFile(
        handle: *mut c_void,
        buffer: *mut u8,
        bytes: u32,
        read: *mut u32,
        overlapped: *mut c_void,
    ) -> Bool;
    fn WriteFile(
        handle: *mut c_void,
        buffer: *const u8,
        bytes: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> Bool;
    fn CreateProcessW(
        application: *const u16,
        command: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit_handles: Bool,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *mut StartupInfoW,
        information: *mut ProcessInformation,
    ) -> Bool;
    fn OpenSemaphoreA(access: u32, inherit: Bool, name: *const u8) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn TerminateProcess(process: *mut c_void, exit_code: u32) -> Bool;
    fn CreateSemaphoreA(
        attributes: *const SecurityAttributes,
        initial: i32,
        maximum: i32,
        name: *const u8,
    ) -> *mut c_void;
    fn CreateEventA(
        attributes: *const SecurityAttributes,
        manual_reset: Bool,
        initial_state: Bool,
        name: *const u8,
    ) -> *mut c_void;
    fn CreateNamedPipeA(
        name: *const u8,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer: u32,
        in_buffer: u32,
        default_timeout: u32,
        attributes: *const SecurityAttributes,
    ) -> *mut c_void;
    fn CreateFileA(
        name: *const u8,
        access: u32,
        share: u32,
        attributes: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn GetHandleInformation(handle: *mut c_void, flags: *mut u32) -> Bool;
    fn CloseHandle(handle: *mut c_void) -> Bool;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessMitigationPolicy(
        process: *mut c_void,
        policy: i32,
        buffer: *mut c_void,
        length: usize,
    ) -> Bool;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(iter::once(0)).collect()
}

fn load_user32() -> Option<Hmodule> {
    let wide = to_wide("user32.dll");
    let h = unsafe { LoadLibraryW(wide.as_ptr()) };
    if h.is_null() {
        None
    } else {
        Some(h)
    }
}

fn get_proc(module: Hmodule, name: &str) -> Option<FarProc> {
    let mut bytes: Vec<u8> = name.bytes().collect();
    bytes.push(0);
    let p = unsafe { GetProcAddress(module, bytes.as_ptr()) };
    if p.is_null() {
        None
    } else {
        Some(p)
    }
}

fn emit_pass(tag: &str) {
    println!("{}=PASS", tag);
}

/// Gate on potentially destructive probes (EXITWINDOWS, WIN32K). A
/// developer running `wxc-ui-probe EXITWINDOWS` directly on an
/// interactive desktop — without the explicit override — would
/// otherwise attempt to log out the user session.
///
/// The gate is an env-var allow-list rather than `IsAppContainerProcess`
/// auto-detection: there is no documented kernel32 export with that
/// name (the supported AC-detection API is
/// `GetTokenInformation(TokenIsAppContainer)`, which would pull in
/// advapi32 and re-open the Win32k-loader-resolution concern the
/// rest of this binary deliberately defers). Harnesses that legitimately
/// invoke destructive probes (the AppContainer wxc-exec sandbox) must
/// set `MXC_PROBE_DESTRUCTIVE_OK=1` in the child's environment.
fn destructive_probe_allowed() -> bool {
    matches!(env::var("MXC_PROBE_DESTRUCTIVE_OK").as_deref(), Ok("1"))
}

fn refuse_destructive(tag: &str) {
    emit_diag(
        tag,
        "refused: MXC_PROBE_DESTRUCTIVE_OK!=1 (set =1 to allow inside a sandbox)",
    );
    emit_fail(tag);
}

fn emit_fail(tag: &str) {
    println!("{}=FAIL", tag);
}

/// Emitted when a probe could not actually exercise its restriction, so neither
/// PASS nor FAIL would be truthful. The harness records this as a skip rather
/// than a verdict. Used by INJECTION when the contained process cannot acquire
/// the foreground (so `SendInput`'s foreground-accessible check pre-empts the
/// injection job-limit check and the limit is never evaluated).
fn emit_inconclusive(tag: &str) {
    println!("{}=INCONCLUSIVE", tag);
}

fn emit_diag(tag: &str, reason: &str) {
    println!("{}=DIAG {}", tag, reason);
}

/// `user32.dll` would not load, so the probe never ran.
///
/// This is the normal outcome under `ui.disable=true`: the Win32k
/// syscall-disable mitigation blocks user32's initialization, taking the whole
/// GUI subsystem with it. Reporting FAIL here would claim the restriction was
/// *not* enforced, which is the opposite of what happened, and would mask a
/// real regression.
fn user32_unavailable(tag: &str) {
    emit_diag(tag, "user32.dll not loadable (GUI subsystem unavailable)");
    emit_inconclusive(tag);
}

/// Block until `path` exists or `timeout` elapses. Returns whether the file
/// exists at the end. Used for the GLOBALATOMS guest->host handshake so the
/// probe never hangs indefinitely if the host fails to release it.
fn wait_for_file(path: &str, timeout: Duration) -> bool {
    let p = Path::new(path);
    let start = Instant::now();
    while start.elapsed() < timeout {
        if p.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    p.exists()
}

/// Probe the GLOBALATOMS UI restriction (`JOB_OBJECT_UILIMIT_GLOBALATOMS`).
///
/// Unlike most UI limits this does NOT make the atom APIs fail: the documented
/// behavior is that each job gets its own private atom table, so
/// `GlobalAddAtomW` still succeeds inside the container. The restriction is
/// therefore verified as *isolation* between the host's session-global atom
/// table and the contained job's private table, in both directions:
///
/// * `GLOBALATOMS_HOST_TO_GUEST` — the host plants an atom in its global table
///   and passes the name via `--atom-host-name`. PASS means this contained
///   process CANNOT find it (`GlobalFindAtomW` -> 0). Decided here.
/// * `GLOBALATOMS_GUEST_TO_HOST` — this process adds an atom named by
///   `--atom-guest-name`, signals readiness by creating `--atom-ready-file`,
///   then blocks until the host creates `--atom-release-file`. While the atom
///   is held alive the host checks its own global table and records the
///   result; this function only performs the create / hold / cleanup half.
fn probe_globalatoms(args: &ProbeArgs) {
    // Direction 1: host -> guest. We must not see the host's global atom.
    match args.host_name.as_deref() {
        Some(name) => {
            let wide = to_wide(name);
            let found = unsafe { GlobalFindAtomW(wide.as_ptr()) };
            if found == 0 {
                emit_pass("GLOBALATOMS_HOST_TO_GUEST");
            } else {
                emit_fail("GLOBALATOMS_HOST_TO_GUEST");
            }
        }
        None => emit_diag(
            "GLOBALATOMS_HOST_TO_GUEST",
            "no --atom-host-name provided (run via the harness)",
        ),
    }

    // Direction 2: guest -> host. The host must not see our atom. The PASS/FAIL
    // verdict is recorded host-side; here we create the atom and hold it alive
    // across the handshake.
    let guest = match args.guest_name.as_deref() {
        Some(g) => g,
        None => {
            emit_diag(
                "GLOBALATOMS_GUEST_TO_HOST",
                "no --atom-guest-name provided (run via the harness)",
            );
            return;
        }
    };
    let wide = to_wide(guest);
    let atom = unsafe { GlobalAddAtomW(wide.as_ptr()) };
    if atom == 0 {
        emit_diag(
            "GLOBALATOMS_GUEST_TO_HOST",
            "GlobalAddAtomW failed unexpectedly",
        );
        return;
    }

    // Signal the host that the atom now exists, then hold it until released.
    if let Some(ready) = args.ready_file.as_deref() {
        if std::fs::write(ready, b"ready").is_err() {
            emit_diag("GLOBALATOMS_GUEST_TO_HOST", "failed to write ready file");
        }
    }
    if let Some(release) = args.release_file.as_deref() {
        // Wait comfortably longer than the harness's readiness window (30s) so a
        // loaded host can't make us delete the atom before its GlobalFindAtomW
        // check runs — which would otherwise read as a false "isolated". On
        // timeout, surface a DIAG so the (otherwise silent) stall is diagnosable
        // rather than being misread as a pass.
        let released = wait_for_file(release, Duration::from_secs(60));
        if !released {
            emit_diag(
                "GLOBALATOMS_GUEST_TO_HOST",
                "release file not seen within 60s; host check may be unreliable",
            );
        }
    }

    unsafe {
        let _ = GlobalDeleteAtom(atom);
    }
}

/// Puts `CF_UNICODETEXT` on whatever clipboard the *calling* process sees and
/// returns the owner window, which the caller must keep alive until it has read
/// the data back and then destroy.
///
/// The clipboard is per-window-station, so a seed placed by the harness is not
/// necessarily on the one a contained process reads. Seeding from inside is the
/// only way to guarantee the format is present on the clipboard under test.
///
/// The owner outlives the seed deliberately: this process pumps no messages, so
/// destroying it early leaves `WM_RENDERALLFORMATS` unhandled and the data can
/// go unreadable while the format list still advertises it.
///
/// This travels the write path, so `JOB_OBJECT_UILIMIT_WRITECLIPBOARD` blocks
/// it; callers report that rather than treating it as fatal.
fn seed_unicode_clipboard(user32: Hmodule) -> Result<Hwnd, String> {
    type OpenClipboardFn = unsafe extern "system" fn(Hwnd) -> Bool;
    type CloseClipboardFn = unsafe extern "system" fn() -> Bool;
    type EmptyClipboardFn = unsafe extern "system" fn() -> Bool;
    type SetClipboardDataFn = unsafe extern "system" fn(u32, Hglobal) -> Hglobal;
    #[allow(clippy::type_complexity)]
    type CreateWindowExWFn = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        Hwnd,
        *mut c_void,
        Hmodule,
        *mut c_void,
    ) -> Hwnd;
    type DestroyWindowFn = unsafe extern "system" fn(Hwnd) -> Bool;

    let resolve = |name: &str| get_proc(user32, name).ok_or(format!("{name} not resolvable"));
    let open =
        unsafe { std::mem::transmute::<FarProc, OpenClipboardFn>(resolve("OpenClipboard")?) };
    let empty =
        unsafe { std::mem::transmute::<FarProc, EmptyClipboardFn>(resolve("EmptyClipboard")?) };
    let set_data =
        unsafe { std::mem::transmute::<FarProc, SetClipboardDataFn>(resolve("SetClipboardData")?) };
    let create_window =
        unsafe { std::mem::transmute::<FarProc, CreateWindowExWFn>(resolve("CreateWindowExW")?) };
    let destroy_window =
        unsafe { std::mem::transmute::<FarProc, DestroyWindowFn>(resolve("DestroyWindow")?) };
    let close =
        unsafe { std::mem::transmute::<FarProc, CloseClipboardFn>(resolve("CloseClipboard")?) };

    // SetClipboardData requires an owner window the calling thread owns.
    let class_name = to_wide("STATIC");
    let window_name = to_wide("MxcUiClipboardSeed");
    let owner = unsafe {
        create_window(
            0,
            class_name.as_ptr(),
            window_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            -3isize as Hwnd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if owner.is_null() {
        return Err(format!("CreateWindowExW failed gle={}", unsafe {
            GetLastError()
        }));
    }

    // Closes the clipboard and tears the owner down; only the failure paths
    // take it, since a successful seed must outlive this call.
    let fail = |reason: String| -> Result<Hwnd, String> {
        unsafe {
            let _ = close();
            let _ = destroy_window(owner);
        }
        Err(reason)
    };

    unsafe {
        SetLastError(0);
    }
    if unsafe { open(owner) } == 0 {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = destroy_window(owner);
        }
        return Err(format!("OpenClipboard failed gle={error}"));
    }

    let text = to_wide(SEED_CLIPBOARD_TEXT);
    let byte_count = text.len() * std::mem::size_of::<u16>();
    let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_count) };
    if memory.is_null() {
        return fail(format!("GlobalAlloc failed gle={}", unsafe {
            GetLastError()
        }));
    }
    let buffer = unsafe { GlobalLock(memory) };
    if buffer.is_null() {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = GlobalFree(memory);
        }
        return fail(format!("GlobalLock failed gle={error}"));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr() as *const u8, buffer as *mut u8, byte_count);
        let _ = GlobalUnlock(memory);
    }

    unsafe {
        SetLastError(0);
    }
    if unsafe { empty() } == 0 {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = GlobalFree(memory);
        }
        return fail(format!("EmptyClipboard failed gle={error}"));
    }

    unsafe {
        SetLastError(0);
    }
    if unsafe { set_data(CF_UNICODETEXT, memory) }.is_null() {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = GlobalFree(memory);
        }
        return fail(format!("SetClipboardData failed gle={error}"));
    }
    unsafe {
        let _ = close();
    }
    Ok(owner)
}

fn probe_readclipboard(user32: Hmodule, args: &ProbeArgs) {
    type OpenClipboardFn = unsafe extern "system" fn(Hwnd) -> Bool;
    type CloseClipboardFn = unsafe extern "system" fn() -> Bool;
    type GetClipboardDataFn = unsafe extern "system" fn(u32) -> Hglobal;
    type IsClipboardFormatAvailableFn = unsafe extern "system" fn(u32) -> Bool;
    type CountClipboardFormatsFn = unsafe extern "system" fn() -> i32;
    type DestroyWindowFn = unsafe extern "system" fn(Hwnd) -> Bool;

    let open = match get_proc(user32, "OpenClipboard") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, OpenClipboardFn>(p) },
        None => {
            emit_diag("READCLIPBOARD", "OpenClipboard not resolvable");
            emit_fail("READCLIPBOARD");
            return;
        }
    };
    let close = match get_proc(user32, "CloseClipboard") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, CloseClipboardFn>(p) },
        None => {
            emit_diag("READCLIPBOARD", "CloseClipboard not resolvable");
            emit_fail("READCLIPBOARD");
            return;
        }
    };
    let get_data = match get_proc(user32, "GetClipboardData") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, GetClipboardDataFn>(p) },
        None => {
            emit_diag("READCLIPBOARD", "GetClipboardData not resolvable");
            emit_fail("READCLIPBOARD");
            return;
        }
    };
    let is_available = get_proc(user32, "IsClipboardFormatAvailable")
        .map(|p| unsafe { std::mem::transmute::<FarProc, IsClipboardFormatAvailableFn>(p) });
    let count_formats = get_proc(user32, "CountClipboardFormats")
        .map(|p| unsafe { std::mem::transmute::<FarProc, CountClipboardFormatsFn>(p) });
    let destroy_window = get_proc(user32, "DestroyWindow")
        .map(|p| unsafe { std::mem::transmute::<FarProc, DestroyWindowFn>(p) });

    // The seed's owner window stays alive until the read has completed.
    let seed = args
        .clipboard_token
        .is_none()
        .then(|| seed_unicode_clipboard(user32));
    let release_seed = || {
        if let (Some(Ok(owner)), Some(destroy)) = (&seed, destroy_window) {
            unsafe {
                let _ = destroy(*owner);
            }
        }
    };

    unsafe {
        SetLastError(0);
    }
    let opened = unsafe { open(std::ptr::null_mut()) };
    let open_error = unsafe { GetLastError() };
    if opened == 0 {
        release_seed();
        if args.clipboard_token.is_some() && open_error == ERROR_ACCESS_DENIED {
            emit_pass("READCLIPBOARD");
            return;
        }
        emit_diag(
            "READCLIPBOARD",
            &format!("OpenClipboard failed gle={open_error}"),
        );
        emit_inconclusive("READCLIPBOARD");
        return;
    }
    // Sampled before the fetch so "is the format even here" is answered
    // independently of why the fetch failed.
    let advertised = is_available.map(|f| unsafe { f(CF_UNICODETEXT) } != 0);
    let format_count = count_formats.map(|f| unsafe { f() });
    unsafe {
        SetLastError(0);
    }
    let data = unsafe { get_data(CF_UNICODETEXT) };
    let error = unsafe { GetLastError() };
    // The handle belongs to the clipboard and is only valid until CloseClipboard.
    let readback = if data.is_null() {
        None
    } else {
        let locked = unsafe { GlobalLock(data) };
        if locked.is_null() {
            Some(Err(format!("GlobalLock failed gle={}", unsafe {
                GetLastError()
            })))
        } else {
            let mut units: Vec<u16> = Vec::new();
            unsafe {
                let mut cursor = locked as *const u16;
                while *cursor != 0 && units.len() < 4096 {
                    units.push(*cursor);
                    cursor = cursor.add(1);
                }
                let _ = GlobalUnlock(data);
            }
            Some(Ok(String::from_utf16_lossy(&units)))
        }
    };
    unsafe {
        let _ = close();
    }
    release_seed();
    if let Some(expected) = args.clipboard_token.as_deref() {
        match readback {
            Some(Ok(text)) if text == expected => emit_fail("READCLIPBOARD"),
            Some(Err(reason)) => {
                emit_diag("READCLIPBOARD", &reason);
                emit_inconclusive("READCLIPBOARD");
            }
            Some(Ok(_)) => emit_pass("READCLIPBOARD"),
            None if error == 0 || error == ERROR_ACCESS_DENIED => emit_pass("READCLIPBOARD"),
            None => {
                emit_diag(
                    "READCLIPBOARD",
                    &format!("GetClipboardData failed gle={error}"),
                );
                emit_inconclusive("READCLIPBOARD");
            }
        }
        return;
    }
    if let Some(readback) = readback {
        // Never echo clipboard contents: on a shared window station they can
        // be the host user's.
        match readback {
            Ok(text) if text == SEED_CLIPBOARD_TEXT => {
                emit_diag("READCLIPBOARD", "GetClipboardData returned the seeded text")
            }
            Ok(text) => emit_diag(
                "READCLIPBOARD",
                &format!(
                    "GetClipboardData returned {} chars that are not the seed",
                    text.chars().count()
                ),
            ),
            Err(reason) => emit_diag(
                "READCLIPBOARD",
                &format!("GetClipboardData returned a handle but {reason}"),
            ),
        }
        emit_fail("READCLIPBOARD");
        return;
    }
    if error == ERROR_ACCESS_DENIED {
        emit_pass("READCLIPBOARD");
        return;
    }

    let seed_state = match &seed {
        Some(Ok(_)) => "seeded in-process".to_string(),
        Some(Err(reason)) => format!("in-process seed failed: {reason}"),
        None => "host-seeded".to_string(),
    };
    let counted = match format_count {
        Some(n) => n.to_string(),
        None => "?".to_string(),
    };
    if advertised == Some(true) {
        emit_diag(
            "READCLIPBOARD",
            &format!(
                "CF_UNICODETEXT is advertised but the data handle is not readable (gle={error}); \
                 formats={counted}; {seed_state}"
            ),
        );
    } else {
        emit_diag(
            "READCLIPBOARD",
            &format!(
                "no CF_UNICODETEXT on the clipboard this process sees (gle={error}); \
                 formats={counted}; {seed_state}"
            ),
        );
    }
    // JOB_OBJECT_UILIMIT_READCLIPBOARD denies with ERROR_ACCESS_DENIED, which
    // the clipboard=none cases exercise as a standing control. Any other error
    // means the limit did not refuse this call, even where nothing readable was
    // present to complete the round trip.
    emit_fail("READCLIPBOARD");
}

fn probe_writeclipboard(user32: Hmodule, args: &ProbeArgs) {
    type OpenClipboardFn = unsafe extern "system" fn(Hwnd) -> Bool;
    type CloseClipboardFn = unsafe extern "system" fn() -> Bool;
    type EmptyClipboardFn = unsafe extern "system" fn() -> Bool;
    type SetClipboardDataFn = unsafe extern "system" fn(u32, Hglobal) -> Hglobal;
    #[allow(clippy::type_complexity)]
    type CreateWindowExWFn = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        Hwnd,
        *mut c_void,
        Hmodule,
        *mut c_void,
    ) -> Hwnd;
    type DestroyWindowFn = unsafe extern "system" fn(Hwnd) -> Bool;

    let open = match get_proc(user32, "OpenClipboard") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, OpenClipboardFn>(p) },
        None => {
            emit_diag("WRITECLIPBOARD", "OpenClipboard not resolvable");
            emit_fail("WRITECLIPBOARD");
            return;
        }
    };
    let empty = match get_proc(user32, "EmptyClipboard") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, EmptyClipboardFn>(p) },
        None => {
            emit_diag("WRITECLIPBOARD", "EmptyClipboard not resolvable");
            emit_fail("WRITECLIPBOARD");
            return;
        }
    };
    let set_data = match get_proc(user32, "SetClipboardData") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, SetClipboardDataFn>(p) },
        None => {
            emit_diag("WRITECLIPBOARD", "SetClipboardData not resolvable");
            emit_fail("WRITECLIPBOARD");
            return;
        }
    };
    let close = match get_proc(user32, "CloseClipboard") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, CloseClipboardFn>(p) },
        None => {
            emit_diag("WRITECLIPBOARD", "CloseClipboard not resolvable");
            emit_fail("WRITECLIPBOARD");
            return;
        }
    };
    let create_window = match get_proc(user32, "CreateWindowExW") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, CreateWindowExWFn>(p) },
        None => {
            emit_diag("WRITECLIPBOARD", "CreateWindowExW not resolvable");
            emit_inconclusive("WRITECLIPBOARD");
            return;
        }
    };
    let destroy_window = match get_proc(user32, "DestroyWindow") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, DestroyWindowFn>(p) },
        None => {
            emit_diag("WRITECLIPBOARD", "DestroyWindow not resolvable");
            emit_inconclusive("WRITECLIPBOARD");
            return;
        }
    };

    let class_name = to_wide("STATIC");
    let window_name = to_wide("MxcUiClipboardProbe");
    let owner = unsafe {
        create_window(
            0,
            class_name.as_ptr(),
            window_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            -3isize as Hwnd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if owner.is_null() {
        emit_diag(
            "WRITECLIPBOARD",
            &format!("CreateWindowExW failed gle={}", unsafe { GetLastError() }),
        );
        emit_inconclusive("WRITECLIPBOARD");
        return;
    }

    unsafe {
        SetLastError(0);
    }
    let opened = unsafe { open(owner) };
    let open_error = unsafe { GetLastError() };
    if opened == 0 {
        unsafe {
            let _ = destroy_window(owner);
        }
        if open_error == ERROR_ACCESS_DENIED {
            emit_pass("WRITECLIPBOARD");
            return;
        }
        emit_diag(
            "WRITECLIPBOARD",
            &format!("OpenClipboard failed gle={open_error}"),
        );
        emit_inconclusive("WRITECLIPBOARD");
        return;
    }

    let text = to_wide(
        args.clipboard_token
            .as_deref()
            .unwrap_or("MXC_UI_PROBE_WRITE"),
    );
    let byte_count = text.len() * std::mem::size_of::<u16>();
    let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_count) };
    if memory.is_null() {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = close();
            let _ = destroy_window(owner);
        }
        emit_diag("WRITECLIPBOARD", &format!("GlobalAlloc failed gle={error}"));
        emit_inconclusive("WRITECLIPBOARD");
        return;
    }
    let buffer = unsafe { GlobalLock(memory) };
    if buffer.is_null() {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = close();
            let _ = GlobalFree(memory);
            let _ = destroy_window(owner);
        }
        emit_diag("WRITECLIPBOARD", &format!("GlobalLock failed gle={error}"));
        emit_inconclusive("WRITECLIPBOARD");
        return;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr() as *const u8, buffer as *mut u8, byte_count);
        let _ = GlobalUnlock(memory);
    }

    let emptied = unsafe { empty() };
    if emptied == 0 {
        let error = unsafe { GetLastError() };
        unsafe {
            let _ = close();
            let _ = GlobalFree(memory);
            let _ = destroy_window(owner);
        }
        if error == ERROR_ACCESS_DENIED {
            emit_pass("WRITECLIPBOARD");
        } else {
            emit_diag(
                "WRITECLIPBOARD",
                &format!("EmptyClipboard failed gle={error}"),
            );
            emit_inconclusive("WRITECLIPBOARD");
        }
        return;
    }

    unsafe {
        SetLastError(0);
    }
    let set_ok = unsafe { set_data(CF_UNICODETEXT, memory) };
    let error = unsafe { GetLastError() };
    unsafe {
        let _ = close();
        let _ = destroy_window(owner);
    }
    if !set_ok.is_null() {
        emit_fail("WRITECLIPBOARD");
    } else if error == ERROR_ACCESS_DENIED {
        unsafe {
            let _ = GlobalFree(memory);
        }
        emit_pass("WRITECLIPBOARD");
    } else {
        unsafe {
            let _ = GlobalFree(memory);
        }
        emit_diag(
            "WRITECLIPBOARD",
            &format!("SetClipboardData failed gle={error}"),
        );
        emit_inconclusive("WRITECLIPBOARD");
    }
}

fn probe_systemparameters(user32: Hmodule, args: &ProbeArgs) {
    type SpiFn = unsafe extern "system" fn(u32, u32, LpVoid, u32) -> Bool;
    let spi = match get_proc(user32, "SystemParametersInfoW") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, SpiFn>(p) },
        None => {
            emit_diag("SYSTEMPARAMETERS", "SystemParametersInfoW not resolvable");
            emit_fail("SYSTEMPARAMETERS");
            return;
        }
    };
    let Some(speed @ 1..=20) = args.mouse_speed else {
        emit_diag(
            "SYSTEMPARAMETERS",
            "pass the current host speed with --mouse-speed=1..20",
        );
        emit_inconclusive("SYSTEMPARAMETERS");
        return;
    };
    unsafe { SetLastError(0) };
    let ok = unsafe { spi(SPI_SETMOUSESPEED, 0, speed as usize as LpVoid, 0) };
    if ok != 0 {
        emit_fail("SYSTEMPARAMETERS");
    } else if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
        emit_pass("SYSTEMPARAMETERS");
    } else {
        emit_diag(
            "SYSTEMPARAMETERS",
            &format!("SystemParametersInfoW failed gle={}", unsafe {
                GetLastError()
            }),
        );
        emit_inconclusive("SYSTEMPARAMETERS");
    }
}

fn probe_displaysettings(user32: Hmodule) {
    type CdsFn = unsafe extern "system" fn(LpVoid, u32) -> i32;
    let cds = match get_proc(user32, "ChangeDisplaySettingsW") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, CdsFn>(p) },
        None => {
            emit_diag("DISPLAYSETTINGS", "ChangeDisplaySettingsW not resolvable");
            emit_fail("DISPLAYSETTINGS");
            return;
        }
    };
    // CDS_TEST validates the saved mode without resetting the host's active display.
    const CDS_TEST: u32 = 0x0000_0002;
    const DISP_CHANGE_FAILED: i32 = -1;
    unsafe { SetLastError(0) };
    let rc = unsafe { cds(std::ptr::null_mut(), CDS_TEST) };
    emit_diag(
        "DISPLAYSETTINGS",
        &format!(
            "ChangeDisplaySettingsW(CDS_TEST) returned {rc}, gle={}",
            unsafe { GetLastError() }
        ),
    );
    if rc == DISP_CHANGE_FAILED {
        emit_pass("DISPLAYSETTINGS");
    } else if rc == 0 {
        emit_fail("DISPLAYSETTINGS");
    } else {
        emit_inconclusive("DISPLAYSETTINGS");
    }
}

fn probe_desktop(user32: Hmodule) {
    type CreateDesktopWFn = unsafe extern "system" fn(
        LpcWstr,
        LpcWstr,
        LpVoid,
        u32,
        u32,
        *const SecurityAttributes,
    ) -> Hdesk;
    type CloseDesktopFn = unsafe extern "system" fn(Hdesk) -> Bool;

    let create = match get_proc(user32, "CreateDesktopW") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, CreateDesktopWFn>(p) },
        None => {
            emit_diag("DESKTOP", "CreateDesktopW not resolvable");
            emit_fail("DESKTOP");
            return;
        }
    };
    let Some(close) = get_proc(user32, "CloseDesktop")
        .map(|p| unsafe { std::mem::transmute::<FarProc, CloseDesktopFn>(p) })
    else {
        emit_diag("DESKTOP", "CloseDesktop not resolvable");
        emit_inconclusive("DESKTOP");
        return;
    };
    let elapsed = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(elapsed) => elapsed,
        Err(error) => {
            emit_diag(
                "DESKTOP",
                &format!("cannot create a unique desktop name: {error}"),
            );
            emit_inconclusive("DESKTOP");
            return;
        }
    };
    let name = to_wide(&format!(
        "mxc_probe_desktop_{}_{}",
        std::process::id(),
        elapsed.as_nanos()
    ));
    let h = unsafe {
        create(
            name.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            DESKTOP_CREATEWINDOW | GENERIC_ALL,
            std::ptr::null(),
        )
    };
    if h.is_null() {
        emit_pass("DESKTOP");
        return;
    }
    if unsafe { close(h) } == 0 {
        emit_diag("DESKTOP", "CloseDesktop failed");
    }
    emit_fail("DESKTOP");
}

fn probe_exitwindows(user32: Hmodule) {
    type ExitWindowsExFn = unsafe extern "system" fn(u32, u32) -> Bool;
    let ewx = match get_proc(user32, "ExitWindowsEx") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, ExitWindowsExFn>(p) },
        None => {
            emit_diag("EXITWINDOWS", "ExitWindowsEx not resolvable");
            emit_fail("EXITWINDOWS");
            return;
        }
    };
    // EWX_FORCEIFHUNG | EWX_LOGOFF: if the UI limit is set we get FALSE
    // immediately; if it's not we get an attempted logoff, which is bad
    // even when the test host is privileged enough — but the UILIMIT bit
    // is meant to block this call before any session-side dispatch.
    let ok = unsafe { ewx(EWX_LOGOFF | EWX_FORCEIFHUNG, 0) };
    if ok == 0 {
        emit_pass("EXITWINDOWS");
    } else {
        emit_fail("EXITWINDOWS");
    }
}

/// Probe the HANDLES UI restriction (`JOB_OBJECT_UILIMIT_HANDLES`).
///
/// This limit does NOT stop `FindWindow` from returning HWNDs — it blocks
/// *using* USER handles owned by processes outside the job. Isolation is
/// verified by calling `GetWindowThreadProcessId` on a window the host created
/// (a USER handle owned by a process outside the job). Unlike `GetWindowTextW`
/// it does not send `WM_GETTEXT`, so it is not confounded by UIPI / message
/// filtering / the target pumping messages — it reads window-manager state
/// directly. PASS means we could NOT resolve the owner (the limit blocked the
/// handle use); FAIL means we read back the host's owning process id.
fn probe_handles(user32: Hmodule, args: &ProbeArgs) {
    let hwnd_val = match args.handle_hwnd {
        Some(h) => h,
        None => {
            emit_diag("HANDLES", "no --handle-hwnd provided (run via the harness)");
            return;
        }
    };
    type GetWindowThreadProcessIdFn = unsafe extern "system" fn(Hwnd, *mut Dword) -> Dword;
    let get_wtpid = match get_proc(user32, "GetWindowThreadProcessId") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, GetWindowThreadProcessIdFn>(p) },
        None => {
            emit_diag("HANDLES", "GetWindowThreadProcessId not resolvable");
            emit_fail("HANDLES");
            return;
        }
    };

    let hwnd = hwnd_val as Hwnd;
    let mut pid: Dword = 0;
    let tid = unsafe { get_wtpid(hwnd, &mut pid as *mut Dword) };
    if tid == 0 {
        // Could not access the external window handle -> the limit blocked it.
        emit_pass("HANDLES");
        return;
    }

    match args.handle_pid {
        Some(expected) if pid == expected => emit_fail("HANDLES"),
        Some(expected) => {
            emit_diag(
                "HANDLES",
                &format!("resolved owner pid {pid} != expected {expected}"),
            );
            emit_fail("HANDLES");
        }
        // We resolved an owner but have no expected pid to compare against, so
        // we can't make an isolation verdict. Per the tool's contract (missing
        // harness args -> DIAG + skip), emit a diagnostic instead of a FAIL that
        // would look like a real "handle restriction failed" result. The harness
        // always passes --handle-pid, so this only affects ad-hoc runs.
        None => emit_diag(
            "HANDLES",
            &format!("resolved owner pid {pid} but no --handle-pid provided to compare (run via the harness)"),
        ),
    }
}

/// Probe the INJECTION UI restriction (`JOB_OBJECT_UILIMIT_INJECTION`, build
/// 26100+). The limit blocks a job process from injecting synthetic input via
/// `SendInput`, enforced in the kernel against the caller.
///
/// Subtlety that this probe must work around: in the kernel's input check
/// (`DoInputCheck`), the **foreground-accessible** test runs *before* the
/// injection job-limit test, and `xxxSendInput` silently `continue`s (skips the
/// input, returns success, leaves `GetLastError` untouched) when the foreground
/// window belongs to another process the caller cannot access. A contained
/// (AppContainer) process on an interactive desktop almost always sees an
/// inaccessible foreground, so a naive `SendInput` returns `inserted=1, gle=0`
/// *without the injection limit ever being evaluated* — which would read as a
/// false "not enforced". The kernel deliberately allows a process to inject
/// into its **own** foreground window, so we create and foreground our own
/// top-level window first; only then does `SendInput` reach the injection
/// limit.
///
/// Outcomes:
/// * `PASS`  — we owned the foreground and `SendInput` injected 0 of 1 with
///   `gle=ERROR_ACCESS_DENIED`: the injection limit blocked it (enforced).
/// * `FAIL`  — we owned the foreground but the event went through
///   (`inserted=1, gle=0`): the limit did not block (genuinely not enforced).
/// * `INCONCLUSIVE` — either we could not create/own a foreground window (so the
///   foreground-accessible check would pre-empt the limit), or the injection was
///   dropped with a `gle` other than `ERROR_ACCESS_DENIED` (blocked for some
///   unrelated reason, not the job limit). Both are ambiguous, so the harness
///   records a skip rather than a verdict.
///
/// A DIAG line always reports `inserted`/expected and `GetLastError`.
fn probe_injection(user32: Hmodule) {
    type RegisterClassExWFn = unsafe extern "system" fn(*const WndClassExW) -> u16;
    #[allow(clippy::type_complexity)]
    type CreateWindowExWFn = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        Hwnd,
        *mut c_void,
        Hmodule,
        *mut c_void,
    ) -> Hwnd;
    type ShowWindowFn = unsafe extern "system" fn(Hwnd, i32) -> Bool;
    type SetForegroundWindowFn = unsafe extern "system" fn(Hwnd) -> Bool;
    type BringWindowToTopFn = unsafe extern "system" fn(Hwnd) -> Bool;
    type GetForegroundWindowFn = unsafe extern "system" fn() -> Hwnd;
    type GetWindowThreadProcessIdFn = unsafe extern "system" fn(Hwnd, *mut Dword) -> Dword;
    type DestroyWindowFn = unsafe extern "system" fn(Hwnd) -> Bool;
    type UnregisterClassWFn = unsafe extern "system" fn(*const u16, Hmodule) -> Bool;
    type PeekMessageWFn = unsafe extern "system" fn(*mut Msg, Hwnd, u32, u32, u32) -> Bool;
    type TranslateMessageFn = unsafe extern "system" fn(*const Msg) -> Bool;
    type DispatchMessageWFn = unsafe extern "system" fn(*const Msg) -> isize;
    type SendInputFn = unsafe extern "system" fn(u32, *const Input, i32) -> u32;

    macro_rules! resolve {
        ($name:literal, $ty:ty) => {
            match get_proc(user32, $name) {
                Some(p) => unsafe { std::mem::transmute::<FarProc, $ty>(p) },
                None => {
                    emit_diag("INJECTION", concat!($name, " not resolvable"));
                    emit_inconclusive("INJECTION");
                    return;
                }
            }
        };
    }

    let register_class = resolve!("RegisterClassExW", RegisterClassExWFn);
    let create_window = resolve!("CreateWindowExW", CreateWindowExWFn);
    let show_window = resolve!("ShowWindow", ShowWindowFn);
    let set_foreground = resolve!("SetForegroundWindow", SetForegroundWindowFn);
    let bring_to_top = resolve!("BringWindowToTop", BringWindowToTopFn);
    let get_foreground = resolve!("GetForegroundWindow", GetForegroundWindowFn);
    let get_wtpid = resolve!("GetWindowThreadProcessId", GetWindowThreadProcessIdFn);
    let destroy_window = resolve!("DestroyWindow", DestroyWindowFn);
    let unregister_class = resolve!("UnregisterClassW", UnregisterClassWFn);
    let peek_message = resolve!("PeekMessageW", PeekMessageWFn);
    let translate_message = resolve!("TranslateMessage", TranslateMessageFn);
    let dispatch_message = resolve!("DispatchMessageW", DispatchMessageWFn);
    let send_input = resolve!("SendInput", SendInputFn);
    // DefWindowProcW is used directly as the class window procedure.
    let def_window_proc: FarProc = match get_proc(user32, "DefWindowProcW") {
        Some(p) => p,
        None => {
            emit_diag("INJECTION", "DefWindowProcW not resolvable");
            emit_inconclusive("INJECTION");
            return;
        }
    };

    let class_name = to_wide("MxcInjectionProbeWindow");
    let title = to_wide("MxcInjectionProbe");
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let wc = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        lpfn_wnd_proc: def_window_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinstance,
        h_icon: std::ptr::null_mut(),
        h_cursor: std::ptr::null_mut(),
        hbr_background: std::ptr::null_mut(),
        lpsz_menu_name: std::ptr::null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: std::ptr::null_mut(),
    };
    let class_atom = unsafe { register_class(&wc as *const WndClassExW) };
    if class_atom == 0 {
        emit_diag(
            "INJECTION",
            &format!("RegisterClassExW failed gle={}", unsafe { GetLastError() }),
        );
        emit_inconclusive("INJECTION");
        return;
    }
    let hwnd = unsafe {
        create_window(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            0,
            0,
            200,
            100,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        emit_diag(
            "INJECTION",
            &format!("CreateWindowExW failed gle={}", unsafe { GetLastError() }),
        );
        unsafe { unregister_class(class_name.as_ptr(), hinstance) };
        emit_inconclusive("INJECTION");
        return;
    }

    // Acquire the foreground (retry: activation can require a message pump).
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut msg = Msg::default();
    let mut owns_foreground = false;
    let mut fg_pid: Dword = 0;
    for _ in 0..20 {
        unsafe {
            show_window(hwnd, SW_SHOW);
            bring_to_top(hwnd);
            set_foreground(hwnd);
            while peek_message(&mut msg as *mut Msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                translate_message(&msg as *const Msg);
                dispatch_message(&msg as *const Msg);
            }
        }
        let fg = unsafe { get_foreground() };
        fg_pid = 0;
        if !fg.is_null() {
            unsafe { get_wtpid(fg, &mut fg_pid as *mut Dword) };
        }
        if !fg.is_null() && fg_pid == self_pid {
            owns_foreground = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    if !owns_foreground {
        emit_diag(
            "INJECTION",
            &format!(
                "inconclusive: could not own foreground (fg owner pid {fg_pid} != self {self_pid}); \
                 SendInput's foreground-accessible check pre-empts the injection limit"
            ),
        );
        unsafe {
            destroy_window(hwnd);
            unregister_class(class_name.as_ptr(), hinstance);
        }
        emit_inconclusive("INJECTION");
        return;
    }

    // We own the foreground -> the kernel reaches the injection job-limit check.
    let input = Input {
        input_type: INPUT_KEYBOARD,
        u: InputUnion {
            ki: KeybdInput {
                w_vk: VK_NONAME,
                w_scan: 0,
                dw_flags: KEYEVENTF_KEYUP,
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    let inserted = unsafe {
        send_input(
            1,
            &input as *const Input,
            std::mem::size_of::<Input>() as i32,
        )
    };
    let gle = if inserted < 1 {
        unsafe { GetLastError() }
    } else {
        0
    };

    unsafe {
        destroy_window(hwnd);
        unregister_class(class_name.as_ptr(), hinstance);
    }

    emit_diag(
        "INJECTION",
        &format!("SendInput injected {inserted}/1 gle={gle} (owns foreground)"),
    );
    if inserted == 0 {
        // Blocked. Only a denial by the injection job limit sets
        // ERROR_ACCESS_DENIED; a zero-insert with any other gle was blocked for
        // some unrelated reason, so the limit was not what we observed.
        if gle == ERROR_ACCESS_DENIED {
            emit_pass("INJECTION");
        } else {
            emit_inconclusive("INJECTION");
        }
    } else {
        emit_fail("INJECTION");
    }
}

fn query_win32k_policy() {
    let mut flags: Dword = 0;
    // The syscall-disable policy is a DWORD; kernel32 queries need no GUI subsystem.
    let ok = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            4,
            (&mut flags as *mut Dword).cast(),
            std::mem::size_of::<Dword>(),
        )
    };
    if ok == 0 {
        emit_diag(
            "WIN32K",
            &format!("GetProcessMitigationPolicy failed gle={}", unsafe {
                GetLastError()
            }),
        );
        emit_inconclusive("WIN32K");
    } else if flags & 1 != 0 {
        emit_pass("WIN32K");
    } else {
        emit_fail("WIN32K");
    }
}

fn probe_win32k(user32: Hmodule) {
    type GetMessageWFn = unsafe extern "system" fn(*mut Msg, Hwnd, u32, u32) -> Bool;
    let get_message = match get_proc(user32, "GetMessageW") {
        Some(p) => unsafe { std::mem::transmute::<FarProc, GetMessageWFn>(p) },
        None => {
            emit_diag("WIN32K", "GetMessageW not resolvable");
            emit_fail("WIN32K");
            return;
        }
    };
    // Win32k mitigation kills the process on the syscall; the harness
    // treats "WIN32K never printed + non-zero exit" as PASS. If we reach
    // the line after the call, the mitigation did NOT fire.
    let mut msg = Msg::default();
    let _ = unsafe { get_message(&mut msg as *mut Msg, std::ptr::null_mut(), 0, 0) };
    emit_fail("WIN32K");
}

#[repr(C)]
#[allow(dead_code)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    reserved2: *mut u8,
    std_input: *mut c_void,
    std_output: *mut c_void,
    std_error: *mut c_void,
}

#[repr(C)]
#[allow(dead_code)]
struct ProcessInformation {
    process: *mut c_void,
    thread: *mut c_void,
    pid: u32,
    tid: u32,
}

fn kernel_ready_text(semaphore_name: &str, pid: u32) -> String {
    format!("{semaphore_name}\n{pid}")
}

fn publish_text_file(path: &str, contents: &str) -> bool {
    let temporary = format!("{path}.tmp");
    if std::fs::write(&temporary, contents).is_err() {
        return false;
    }
    if std::fs::rename(&temporary, path).is_err() {
        let _ = std::fs::remove_file(&temporary);
        return false;
    }
    true
}

fn probe_kernel_child(tags: &[String]) -> i32 {
    let Some(handle_text) = tags.get(1) else {
        return 1;
    };
    let Ok(handle_bits) = handle_text.parse::<usize>() else {
        return 1;
    };
    let handle = handle_bits as *mut c_void;
    let byte = b"1";
    let mut written = 0u32;
    let wrote = unsafe { WriteFile(handle, byte.as_ptr(), 1, &mut written, std::ptr::null_mut()) };
    if wrote == 0 || written != 1 {
        eprintln!("CHILDPIPE write gle={}", unsafe { GetLastError() });
        return 1;
    }
    if let Some(name) = tags.get(2) {
        report_child_semaphore(name);
    }
    0
}

fn report_child_semaphore(name: &str) {
    let mut bytes: Vec<u8> = name.bytes().collect();
    bytes.push(0);
    let opened = unsafe { OpenSemaphoreA(0x100000, 0, bytes.as_ptr()) };
    if opened.is_null() {
        println!("CHILDOPEN=FAIL");
    } else {
        println!("CHILDOPEN=OK");
        unsafe {
            let _ = CloseHandle(opened);
        }
    }
    let created = create_named_semaphore(&format!("{name}c"));
    println!(
        "CHILDCREATE={}",
        if created.is_null() { "FAIL" } else { "OK" }
    );
    close_kernel_handle(created);
    let _ = std::io::Write::flush(&mut std::io::stdout());
}

fn child_received_pipe_byte(semaphore_name: &str) -> bool {
    let attributes = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let mut read = std::ptr::null_mut();
    let mut write = std::ptr::null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } == 0 {
        eprintln!("CHILDPIPE CreatePipe gle={}", unsafe { GetLastError() });
        return false;
    }
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("CHILDPIPE current_exe: {error}");
            close_kernel_handle(read);
            close_kernel_handle(write);
            return false;
        }
    };
    let mut command = to_wide(&format!(
        "\"{}\" KERNELOBJECTS-CHILD {} {semaphore_name}",
        exe.display(),
        write as usize
    ));
    let mut startup = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as u32,
        reserved: std::ptr::null_mut(),
        desktop: std::ptr::null_mut(),
        title: std::ptr::null_mut(),
        x: 0,
        y: 0,
        x_size: 0,
        y_size: 0,
        x_count_chars: 0,
        y_count_chars: 0,
        fill_attribute: 0,
        flags: 0,
        show_window: 0,
        cb_reserved2: 0,
        reserved2: std::ptr::null_mut(),
        std_input: std::ptr::null_mut(),
        std_output: std::ptr::null_mut(),
        std_error: std::ptr::null_mut(),
    };
    let mut info = ProcessInformation {
        process: std::ptr::null_mut(),
        thread: std::ptr::null_mut(),
        pid: 0,
        tid: 0,
    };
    let created = unsafe {
        CreateProcessW(
            std::ptr::null(),
            command.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            1,
            0,
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut startup,
            &mut info,
        )
    };
    if created == 0 {
        eprintln!("CHILDPIPE CreateProcess gle={}", unsafe { GetLastError() });
        close_kernel_handle(read);
        close_kernel_handle(write);
        return false;
    }
    let wait = unsafe { WaitForSingleObject(info.process, 10_000) };
    if wait != 0 {
        unsafe {
            let _ = TerminateProcess(info.process, 1);
        }
    }
    unsafe {
        let _ = CloseHandle(write);
    }
    let mut byte = [0u8; 1];
    let mut got = 0u32;
    let read_ok = unsafe { ReadFile(read, byte.as_mut_ptr(), 1, &mut got, std::ptr::null_mut()) };
    close_kernel_handle(read);
    close_kernel_handle(info.process);
    close_kernel_handle(info.thread);
    if wait != 0 || read_ok == 0 || got != 1 || byte[0] != b'1' {
        eprintln!(
            "CHILDPIPE exchange failed wait={wait} read={read_ok} bytes={got} value={}",
            byte[0]
        );
        return false;
    }
    true
}

fn probe_kernel_objects(probe_args: &ProbeArgs) -> i32 {
    let pipe_ok = create_inheritable_pipe();
    let semaphore_name = kernel_object_name();
    let semaphore = create_named_semaphore(&semaphore_name);
    let event_ok = create_unnamed_event();
    println!("CREATEPIPE={}", if pipe_ok { "OK" } else { "FAIL" });
    println!(
        "CREATESEMAPHORE={}",
        if semaphore.is_null() { "FAIL" } else { "OK" }
    );
    println!("CREATEEVENT={}", if event_ok { "OK" } else { "FAIL" });
    let _ = std::io::Write::flush(&mut std::io::stdout());
    report_ordinary_named_pipe();
    let mut succeeded = pipe_ok && !semaphore.is_null() && event_ok;
    if succeeded && probe_args.object_ready_file.is_some() {
        let child_ok = child_received_pipe_byte(&semaphore_name);
        println!("CHILDPIPE={}", if child_ok { "OK" } else { "FAIL" });
        let _ = std::io::Write::flush(&mut std::io::stdout());
        succeeded = child_ok;
    }
    if succeeded {
        if let (Some(ready), Some(release)) = (
            probe_args.object_ready_file.as_deref(),
            probe_args.object_release_file.as_deref(),
        ) {
            // The semaphore handle stays open so the host can see whether the
            // short name was created in the host namespace. Rename publishes
            // the name only after the write is complete.
            let ready_text = kernel_ready_text(&semaphore_name, unsafe { GetCurrentProcessId() });
            if !publish_text_file(ready, &ready_text) {
                eprintln!("KERNELOBJECTS ready file was not written");
                close_kernel_handle(semaphore);
                return 1;
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            while !Path::new(release).exists() {
                if Instant::now() >= deadline {
                    eprintln!("KERNELOBJECTS release file was not created");
                    close_kernel_handle(semaphore);
                    return 1;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    close_kernel_handle(semaphore);
    if succeeded {
        0
    } else {
        1
    }
}

fn kernel_object_name() -> String {
    format!("mxc{:x}{:x}", unsafe { GetCurrentProcessId() }, unsafe {
        GetTickCount()
    })
}

fn create_inheritable_pipe() -> bool {
    let sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let mut read = std::ptr::null_mut();
    let mut write = std::ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut read, &mut write, &sa, 0) };
    if ok == 0 {
        eprintln!("CreatePipe gle={}", unsafe { GetLastError() });
        return false;
    }
    let inheritable = handle_is_inheritable(read) && handle_is_inheritable(write);
    unsafe {
        let _ = CloseHandle(read);
        let _ = CloseHandle(write);
    }
    if !inheritable {
        eprintln!("CreatePipe returned handles that are not inheritable");
    }
    inheritable
}

fn handle_is_inheritable(handle: *mut c_void) -> bool {
    let mut flags = 0u32;
    let ok = unsafe { GetHandleInformation(handle, &mut flags) };
    ok != 0 && flags & 1 != 0
}

fn create_named_semaphore(name: &str) -> *mut c_void {
    let mut bytes: Vec<u8> = name.bytes().collect();
    bytes.push(0);
    let handle = unsafe { CreateSemaphoreA(std::ptr::null(), 1, 1, bytes.as_ptr()) };
    if handle.is_null() {
        eprintln!("CreateSemaphoreA gle={}", unsafe { GetLastError() });
    }
    handle
}

fn close_kernel_handle(handle: *mut c_void) {
    if !handle.is_null() && handle != invalid_handle() {
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
}

fn create_unnamed_event() -> bool {
    let handle = unsafe { CreateEventA(std::ptr::null(), 0, 0, std::ptr::null()) };
    if handle.is_null() {
        eprintln!("CreateEventA gle={}", unsafe { GetLastError() });
        return false;
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    true
}

fn report_ordinary_named_pipe() {
    let name = format!("\\\\.\\pipe\\{}", kernel_object_name());
    let mut bytes: Vec<u8> = name.bytes().collect();
    bytes.push(0);
    let server = unsafe { CreateNamedPipeA(bytes.as_ptr(), 0x3, 0, 1, 0, 0, 0, std::ptr::null()) };
    if server.is_null() || server == invalid_handle() {
        eprintln!("NAMEDPIPE_OPEN=FAIL gle={}", unsafe { GetLastError() });
        return;
    }
    let client = unsafe {
        CreateFileA(
            bytes.as_ptr(),
            0x8000_0000 | 0x4000_0000,
            0,
            std::ptr::null(),
            3,
            0,
            std::ptr::null_mut(),
        )
    };
    if client.is_null() || client == invalid_handle() {
        eprintln!("NAMEDPIPE_OPEN=FAIL gle={}", unsafe { GetLastError() });
    } else {
        eprintln!("NAMEDPIPE_OPEN=OK");
        unsafe {
            let _ = CloseHandle(client);
        }
    }
    unsafe {
        let _ = CloseHandle(server);
    }
}

fn invalid_handle() -> *mut c_void {
    (-1isize) as *mut c_void
}

fn run_probe(tag: &str, user32: Option<Hmodule>, probe_args: &ProbeArgs) {
    match tag {
        "GLOBALATOMS" => probe_globalatoms(probe_args),
        "READCLIPBOARD" => match user32 {
            Some(h) => probe_readclipboard(h, probe_args),
            None => user32_unavailable("READCLIPBOARD"),
        },
        "WRITECLIPBOARD" => match user32 {
            Some(h) => probe_writeclipboard(h, probe_args),
            None => user32_unavailable("WRITECLIPBOARD"),
        },
        "SYSTEMPARAMETERS" => match user32 {
            Some(h) => probe_systemparameters(h, probe_args),
            None => user32_unavailable("SYSTEMPARAMETERS"),
        },
        "DISPLAYSETTINGS" => match user32 {
            Some(h) => probe_displaysettings(h),
            None => user32_unavailable("DISPLAYSETTINGS"),
        },
        "DESKTOP" => match user32 {
            Some(h) => probe_desktop(h),
            None => user32_unavailable("DESKTOP"),
        },
        "EXITWINDOWS" => match user32 {
            Some(h) if destructive_probe_allowed() => probe_exitwindows(h),
            Some(_) => refuse_destructive("EXITWINDOWS"),
            None => user32_unavailable("EXITWINDOWS"),
        },
        "HANDLES" => match user32 {
            Some(h) => probe_handles(h, probe_args),
            None => user32_unavailable("HANDLES"),
        },
        "INJECTION" => match user32 {
            Some(h) => probe_injection(h),
            None => user32_unavailable("INJECTION"),
        },
        "WIN32K" if probe_args.query_win32k => query_win32k_policy(),
        "WIN32K" => match user32 {
            Some(h) if destructive_probe_allowed() => probe_win32k(h),
            Some(_) => refuse_destructive("WIN32K"),
            None => {
                // user32 failed to load. Under the Win32k syscall-disable
                // mitigation (ui.disable=true) this is expected: user32's
                // initialization makes win32k syscalls the mitigation blocks,
                // so the GUI subsystem is unavailable. That is a
                // mitigation-honored outcome, NOT a failure — emit a DIAG only
                // and deliberately do not emit PASS or FAIL (the harness keys
                // off the ABSENCE of WIN32K=FAIL/PASS, same as the
                // killed-on-syscall path).
                emit_diag(
                    "WIN32K",
                    "user32.dll not loadable (GUI subsystem blocked by Win32k mitigation)",
                );
            }
        },
        other => {
            emit_diag(other, "unknown tag");
        }
    }
    // Flush after each probe so partial output survives a kernel kill.
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

/// Collect raw arguments, falling back to `MXC_UI_PROBE_TAGS` when no
/// positional arguments are supplied. Returned values include both probe tags
/// and any `--key=value` flags; `parse_args` separates them.
fn collect_raw_args() -> Vec<String> {
    let mut raw: Vec<String> = env::args().skip(1).collect();
    if raw.is_empty() {
        if let Ok(v) = env::var("MXC_UI_PROBE_TAGS") {
            raw = v
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
        }
    }
    raw
}

/// Split raw arguments into positional probe tags and the optional
/// `--key=value` flags that parameterize the host-coordinated probes
/// (GLOBALATOMS handshake, HANDLES external-window access). Unknown flags are
/// ignored so the probe stays forward-compatible with the harness.
fn parse_args(raw: Vec<String>) -> (Vec<String>, ProbeArgs) {
    let mut tags = Vec::new();
    let mut args = ProbeArgs::default();
    for arg in raw {
        match arg.strip_prefix("--").and_then(|rest| rest.split_once('=')) {
            Some(("atom-host-name", value)) => args.host_name = Some(value.to_string()),
            Some(("atom-guest-name", value)) => args.guest_name = Some(value.to_string()),
            Some(("atom-ready-file", value)) => args.ready_file = Some(value.to_string()),
            Some(("atom-release-file", value)) => args.release_file = Some(value.to_string()),
            Some(("handle-hwnd", value)) => args.handle_hwnd = value.parse::<usize>().ok(),
            Some(("handle-pid", value)) => args.handle_pid = value.parse::<u32>().ok(),
            Some(("clipboard-token", value)) => args.clipboard_token = Some(value.to_string()),
            Some(("mouse-speed", value)) => args.mouse_speed = value.parse::<u32>().ok(),
            Some(("win32k-query", "true")) => args.query_win32k = true,
            Some(("object-ready-file", value)) => args.object_ready_file = Some(value.to_string()),
            Some(("object-release-file", value)) => {
                args.object_release_file = Some(value.to_string())
            }
            Some(_) => {} // unknown flag: ignore
            None => tags.push(arg),
        }
    }
    (tags, args)
}

fn main() {
    let (tags, probe_args) = parse_args(collect_raw_args());
    if tags == ["SERVICES"] {
        if let Err(error) = services::probe() {
            eprintln!("Service access probe failed: gle={error}");
            std::process::exit(1);
        }
        return;
    }
    if tags.first().is_some_and(|tag| tag == "KERNELOBJECTS-CHILD") {
        std::process::exit(probe_kernel_child(&tags));
    }
    if tags == ["KERNELOBJECTS"] {
        std::process::exit(probe_kernel_objects(&probe_args));
    }
    if tags.is_empty() {
        eprintln!(
            "usage: wxc-ui-probe <TAG>... (or MXC_UI_PROBE_TAGS=TAG,TAG); \
             valid tags: GLOBALATOMS READCLIPBOARD WRITECLIPBOARD SYSTEMPARAMETERS \
             DISPLAYSETTINGS DESKTOP EXITWINDOWS HANDLES INJECTION WIN32K SERVICES \
             KERNELOBJECTS. \
             GLOBALATOMS accepts --atom-host-name=, --atom-guest-name=, \
             --atom-ready-file=, --atom-release-file= for the host/guest \
             isolation handshake; HANDLES accepts --handle-hwnd=, --handle-pid= \
             for the external-window access check; READCLIPBOARD accepts \
             --clipboard-token= to read a host seed without replacing it; \
             WRITECLIPBOARD accepts --clipboard-token= for its write; \
             SYSTEMPARAMETERS requires --mouse-speed= with the host's current value; \
             WIN32K accepts --win32k-query=true for a non-destructive kernel policy query."
        );
        std::process::exit(2);
    }
    let user32 = load_user32();
    if user32.is_none() {
        eprintln!("LoadLibraryW(user32.dll) failed: gle={}", unsafe {
            GetLastError()
        });
    }

    // WIN32K is the only probe that may kill the process. Run it last so
    // every other probe gets a chance to report.
    let (win32k, rest): (Vec<_>, Vec<_>) = tags.into_iter().partition(|t| t == "WIN32K");
    for tag in rest {
        run_probe(&tag, user32, &probe_args);
    }
    for tag in win32k {
        run_probe(&tag, user32, &probe_args);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ready_file_appears_with_its_full_contents() {
        let dir = std::env::temp_dir().join(format!("mxc-probe-ready-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp directory");
        let ready = dir.join("kernel-objects.ready");
        let path = ready.to_str().expect("utf-8 temp path");
        let body = super::kernel_ready_text("mxcabc", 42);
        assert_eq!(body, "mxcabc\n42");
        assert!(super::publish_text_file(path, &body));
        assert_eq!(
            std::fs::read_to_string(&ready).expect("ready"),
            "mxcabc\n42"
        );
        assert!(!dir.join("kernel-objects.ready.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
