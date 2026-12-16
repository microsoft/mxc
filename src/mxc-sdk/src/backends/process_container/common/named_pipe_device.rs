// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Package-SID access on the named-pipe device for one ProcessContainer.
//!
//! `CreatePipe` creates `\\.\pipe\Win32Pipes.<pid>.<n>`. That name is not
//! under a per-container directory, so a token whose package SID is absent
//! from the device DACL is denied before the pipe exists. The grant adds one
//! allow entry for that SID. Teardown removes that entry and leaves every
//! other entry, including a pre-existing allow or deny for the same SID.
//!
//! The device is shared by every MXC process on the machine. Holders are
//! recorded under `%ProgramData%\MXC\named-pipe-grants` and updated while a
//! file lock is held, including the DACL write. A later launch drops records
//! whose process has exited and retries a removal that failed. A null device
//! DACL, a deny entry, and a host that cannot edit the device leave the DACL
//! unchanged. The session object directory is not modified.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, FILETIME, HANDLE, HLOCAL, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetNamedSecurityInfoW,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AclSizeInformation, AddAccessAllowedAceEx, AddAce, CopySid, EqualSid, GetAce,
    GetAclInformation, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    InitializeAcl, IsValidSid, TokenAppContainerSid, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::Storage::FileSystem::{
    LockFileEx, UnlockFileEx, FILE_CREATE_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_READ_EA, FILE_WRITE_ATTRIBUTES, LOCKFILE_EXCLUSIVE_LOCK, READ_CONTROL, SYNCHRONIZE,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::IO::OVERLAPPED;
use windows_core::{PCWSTR, PWSTR};

use crate::backend_modules::process_container_object_namespace::is_container_package_sid;
use crate::mxc_common::logger::Logger;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_FLAG: u8 = 0x08;
/// `ERROR_INVALID_ACL`.
const ERROR_INVALID_ACL: u32 = 1336;
/// `ERROR_INVALID_PARAMETER`. OpenProcess returns this when the pid is gone.
const ERROR_INVALID_PARAMETER: u32 = 87;
/// `SECURITY_MAX_SID_SIZE`.
const MAX_SID_BYTES: usize = 68;
const PIPE_DEVICE: &str = "\\\\.\\pipe";
const HOLDER_LOCK_NAME: &str = "lock";
/// Refuse to rewrite a device DACL larger than this.
const MAX_ACL_BYTES: u32 = 64 * 1024;

/// Rights `CreatePipe` requests on a new name. `NtCreateNamedPipeFile` is
/// called with `GENERIC_READ | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE`, and
/// NPFS also requires `FILE_CREATE_PIPE_INSTANCE`. `FILE_WRITE_DATA` is not
/// part of that check; the write handle opens the new pipe, not the device.
const PIPE_CREATE_MASK: u32 = FILE_CREATE_PIPE_INSTANCE.0
    | FILE_READ_DATA.0
    | FILE_READ_EA.0
    | FILE_READ_ATTRIBUTES.0
    | FILE_WRITE_ATTRIBUTES.0
    | READ_CONTROL.0
    | SYNCHRONIZE.0;

#[repr(C)]
struct AceHeader {
    ace_type: u8,
    ace_flags: u8,
    ace_size: u16,
}

/// SID bytes aligned for `EqualSid` and `CopySid`.
#[repr(C, align(8))]
#[derive(Clone)]
struct PackageSid {
    bytes: [u8; MAX_SID_BYTES],
    len: u8,
}

impl PartialEq for PackageSid {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PackageSid {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    fn as_psid(&self) -> PSID {
        PSID(self.bytes.as_ptr().cast_mut().cast())
    }

    fn as_psid_mut(&mut self) -> PSID {
        PSID(self.bytes.as_mut_ptr().cast())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceAccess {
    NullDacl,
    DenyBlocks,
    Sufficient { marker: bool },
    Insufficient { marker: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrantPlan {
    Skip,
    TrackOnly,
    AddAceAndTrack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AclEdit {
    AddMarker,
    RemoveOneMarker,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Holder {
    pid: u32,
    creation: u64,
    count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HolderTable {
    owned: bool,
    holders: Vec<Holder>,
}

impl HolderTable {
    fn to_text(&self) -> String {
        let mut text = if self.owned {
            String::from("owned\n")
        } else {
            String::from("free\n")
        };
        for holder in &self.holders {
            text.push_str(&format!(
                "{} {} {}\n",
                holder.pid, holder.creation, holder.count
            ));
        }
        text
    }
}

struct SidAces {
    allow: u32,
    deny: u32,
    marker: bool,
}

/// Removes the package-SID pipe grant when the last live holder exits.
pub(crate) struct PipeDeviceGrant {
    sid_text: String,
    pid: u32,
    creation: u64,
}

impl Drop for PipeDeviceGrant {
    fn drop(&mut self) {
        let Ok(_lock) = GrantLock::acquire() else {
            log_grant_error("holder lock was not acquired");
            return;
        };
        sweep_abandoned();
        let Ok(dir) = grant_dir() else {
            log_grant_error("holder directory was not opened");
            return;
        };
        let Ok(mut table) = load_table_in(&dir, &self.sid_text) else {
            log_grant_error("holder record could not be read");
            return;
        };
        let revoke = release_holder(&mut table, self.pid, self.creation);
        if save_table_in(&dir, &self.sid_text, &table).is_err() {
            log_grant_error("holder record could not be saved");
            return;
        }
        if !revoke {
            return;
        }
        if let Err(error) = revoke_recorded_sid(&self.sid_text) {
            log_grant_error(&format!("could not be removed (Win32 error {})", error.0));
            return;
        }
        table.owned = false;
        if save_table_in(&dir, &self.sid_text, &table).is_err() {
            log_grant_error("holder record could not be saved");
        }
    }
}

/// Grant `process`'s package SID create access on the named-pipe device.
///
/// Returns `None` when there is nothing to undo: the token has no package
/// SID, the SID is a well-known group, the device already allows it through
/// an entry this process did not add, or the host cannot edit the device.
pub(crate) fn grant_for_process(process: HANDLE, logger: &mut Logger) -> Option<PipeDeviceGrant> {
    let sid = match package_sid(process) {
        Ok(Some(sid)) => sid,
        Ok(None) => return None,
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            return None;
        }
    };
    let Some(sid_text) = sid_text(&sid).filter(|text| is_container_package_sid(text)) else {
        warn_skip(logger, "token SID is not a package SID");
        return None;
    };
    let creation = match current_creation() {
        Ok(creation) => creation,
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            return None;
        }
    };
    let pid = unsafe { GetCurrentProcessId() };
    let Ok(_lock) = GrantLock::acquire() else {
        return skip_without_holder_table(&sid, logger);
    };
    sweep_abandoned();
    match track_grant(&sid, &sid_text, pid, creation, logger) {
        Ok(grant) => grant,
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            None
        }
    }
}

/// A missing holder directory must not hide a device that already allows
/// pipe creation, and it must not add an entry that this process cannot
/// record.
fn skip_without_holder_table(sid: &PackageSid, logger: &mut Logger) -> Option<PipeDeviceGrant> {
    match device_access(sid) {
        Ok(DeviceAccess::NullDacl | DeviceAccess::Sufficient { marker: false }) => None,
        Ok(DeviceAccess::DenyBlocks) => {
            warn_skip(logger, "a deny entry blocks pipe creation");
            None
        }
        Ok(_) => {
            warn_skip(logger, "holder table could not be locked");
            None
        }
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            None
        }
    }
}

fn warn_skip(logger: &mut Logger, detail: &str) {
    logger.warning_line(&format!("named-pipe device grant skipped ({detail})"));
}

fn log_grant_error(action: &str) {
    crate::learning_mode_core::capture_output::write_stderr_line_best_effort(format_args!(
        "named-pipe device grant {action}"
    ));
}

fn plan(access: DeviceAccess, owned: bool) -> GrantPlan {
    match access {
        DeviceAccess::NullDacl | DeviceAccess::DenyBlocks => GrantPlan::Skip,
        DeviceAccess::Sufficient { marker: false } => GrantPlan::Skip,
        DeviceAccess::Sufficient { marker: true } if owned => GrantPlan::TrackOnly,
        DeviceAccess::Sufficient { marker: true } => GrantPlan::Skip,
        DeviceAccess::Insufficient { marker: true } if owned => GrantPlan::TrackOnly,
        // A matching entry we did not record is left alone. Adopting it would
        // let teardown delete an entry some other host added.
        DeviceAccess::Insufficient { marker: true } => GrantPlan::Skip,
        DeviceAccess::Insufficient { marker: false } => GrantPlan::AddAceAndTrack,
    }
}

fn add_holder(table: &mut HolderTable, pid: u32, creation: u64) {
    if let Some(holder) = table
        .holders
        .iter_mut()
        .find(|holder| holder.pid == pid && holder.creation == creation)
    {
        holder.count = holder.count.saturating_add(1);
        return;
    }
    table.holders.push(Holder {
        pid,
        creation,
        count: 1,
    });
}

/// Decrement one hold. Returns whether this process now owns the marker and
/// no live holder remains, so the caller should remove that one entry.
fn release_holder(table: &mut HolderTable, pid: u32, creation: u64) -> bool {
    let Some(index) = table
        .holders
        .iter()
        .position(|holder| holder.pid == pid && holder.creation == creation)
    else {
        return false;
    };
    if table.holders[index].count > 1 {
        table.holders[index].count -= 1;
        return false;
    }
    table.holders.remove(index);
    table.owned && table.holders.is_empty()
}

/// Drop holders `live` rejects. Returns whether a recorded marker should be
/// removed because no holder is left.
fn sweep_dead(table: &mut HolderTable, mut live: impl FnMut(u32, u64) -> bool) -> bool {
    table
        .holders
        .retain(|holder| live(holder.pid, holder.creation));
    table.owned && table.holders.is_empty()
}

fn parse_holder_table(text: &str) -> Result<HolderTable, WIN32_ERROR> {
    let mut lines = text.lines().filter(|line| !line.is_empty());
    let Some(flag) = lines.next() else {
        return Ok(HolderTable::default());
    };
    let owned = match flag {
        "owned" => true,
        "free" => false,
        _ => return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER)),
    };
    let mut holders = Vec::new();
    for line in lines {
        let mut parts = line.split(' ');
        let pid = parts
            .next()
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or(WIN32_ERROR(ERROR_INVALID_PARAMETER))?;
        let creation = parts
            .next()
            .and_then(|part| part.parse::<u64>().ok())
            .ok_or(WIN32_ERROR(ERROR_INVALID_PARAMETER))?;
        let count = parts
            .next()
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or(WIN32_ERROR(ERROR_INVALID_PARAMETER))?;
        if parts.next().is_some() || pid == 0 || count == 0 {
            return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
        }
        holders.push(Holder {
            pid,
            creation,
            count,
        });
    }
    Ok(HolderTable { owned, holders })
}

fn track_grant(
    sid: &PackageSid,
    sid_text: &str,
    pid: u32,
    creation: u64,
    logger: &mut Logger,
) -> Result<Option<PipeDeviceGrant>, WIN32_ERROR> {
    let dir = grant_dir()?;
    let mut table = load_table_in(&dir, sid_text)?;
    let access = device_access(sid)?;
    if matches!(access, DeviceAccess::DenyBlocks) {
        warn_skip(logger, "a deny entry blocks pipe creation");
        return Ok(None);
    }
    let grant = PipeDeviceGrant {
        sid_text: sid_text.to_string(),
        pid,
        creation,
    };
    match plan(access, table.owned) {
        GrantPlan::Skip => Ok(None),
        GrantPlan::TrackOnly => {
            add_holder(&mut table, pid, creation);
            save_table_in(&dir, sid_text, &table)?;
            Ok(Some(grant))
        }
        GrantPlan::AddAceAndTrack => {
            table.owned = true;
            add_holder(&mut table, pid, creation);
            save_table_in(&dir, sid_text, &table)?;
            if let Err(error) = add_marker(sid) {
                if !device_has_marker(sid) {
                    let last = release_holder(&mut table, pid, creation);
                    if last {
                        table.owned = false;
                    }
                    let _ = save_table_in(&dir, sid_text, &table);
                    return Err(error);
                }
            }
            Ok(Some(grant))
        }
    }
}

struct GrantLock {
    file: std::fs::File,
}

impl GrantLock {
    fn acquire() -> Result<Self, WIN32_ERROR> {
        use std::os::windows::io::AsRawHandle;

        let dir = grant_dir()?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(HOLDER_LOCK_NAME))
            .map_err(io_to_win32)?;
        let mut overlapped = OVERLAPPED::default();
        // SAFETY: `file` stays open until this guard drops, and `overlapped`
        // is a zeroed synchronous lock request that outlives the call.
        unsafe {
            LockFileEx(
                HANDLE(file.as_raw_handle()),
                LOCKFILE_EXCLUSIVE_LOCK,
                Some(0),
                1,
                0,
                &mut overlapped,
            )
        }
        .map_err(win32_from_error)?;
        Ok(Self { file })
    }
}

impl Drop for GrantLock {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;

        let mut overlapped = OVERLAPPED::default();
        unsafe {
            let _ = UnlockFileEx(
                HANDLE(self.file.as_raw_handle()),
                Some(0),
                1,
                0,
                &mut overlapped,
            );
        }
    }
}

fn grant_dir() -> Result<PathBuf, WIN32_ERROR> {
    let mut root = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    root.push("MXC");
    root.push("named-pipe-grants");
    std::fs::create_dir_all(&root).map_err(io_to_win32)?;
    Ok(root)
}

fn load_table_in(dir: &Path, name: &str) -> Result<HolderTable, WIN32_ERROR> {
    if !is_container_package_sid(name) {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    match std::fs::read_to_string(dir.join(name)) {
        Ok(text) => parse_holder_table(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(HolderTable::default()),
        Err(error) => Err(io_to_win32(error)),
    }
}

fn save_table_in(dir: &Path, name: &str, table: &HolderTable) -> Result<(), WIN32_ERROR> {
    if !is_container_package_sid(name) {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let path = dir.join(name);
    let temporary = dir.join(format!("{name}.tmp"));
    std::fs::write(&temporary, table.to_text()).map_err(io_to_win32)?;
    if path.exists() {
        let destination = wide_path(&path);
        let replacement = wide_path(&temporary);
        // SAFETY: both paths are NUL-terminated and live for the call. A null
        // backup path asks the API not to leave a third file.
        unsafe {
            windows::Win32::Storage::FileSystem::ReplaceFileW(
                PCWSTR(destination.as_ptr()),
                PCWSTR(replacement.as_ptr()),
                PCWSTR::null(),
                Default::default(),
                None,
                None,
            )
        }
        .map_err(win32_from_error)?;
    } else if let Err(error) = std::fs::rename(&temporary, &path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(io_to_win32(error));
    }
    Ok(())
}

fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn sweep_abandoned() {
    let Ok(dir) = grant_dir() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name != HOLDER_LOCK_NAME && !name.ends_with(".tmp") && is_container_package_sid(name)
        })
        .collect();
    for name in names {
        let Ok(mut table) = load_table_in(&dir, &name) else {
            continue;
        };
        let before = table.clone();
        let revoke = sweep_dead(&mut table, holder_is_live);
        if revoke {
            match revoke_recorded_sid(&name) {
                Ok(()) => table.owned = false,
                Err(error) => {
                    log_grant_error(&format!("could not be removed (Win32 error {})", error.0));
                }
            }
        }
        if table != before && save_table_in(&dir, &name, &table).is_err() {
            log_grant_error("holder record could not be saved");
        }
    }
}

fn holder_is_live(pid: u32, creation: u64) -> bool {
    if pid == 0 {
        return false;
    }
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => handle,
        // A process we cannot open may still be running. Treat only a missing
        // pid as dead so a shared grant is not removed out from under it.
        Err(error) => return win32_from_error(error).0 != ERROR_INVALID_PARAMETER,
    };
    let mut created = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let times = unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) };
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    times.is_ok() && wait == WAIT_TIMEOUT && filetime_u64(&created) == creation
}

fn current_creation() -> Result<u64, WIN32_ERROR> {
    let mut created = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `GetCurrentProcess` is a pseudo-handle and must not be closed.
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    }
    .map_err(win32_from_error)?;
    Ok(filetime_u64(&created))
}

fn filetime_u64(value: &FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

fn io_to_win32(error: std::io::Error) -> WIN32_ERROR {
    match error.raw_os_error() {
        Some(code) if code > 0 => WIN32_ERROR(u32::try_from(code).unwrap_or(1)),
        _ => WIN32_ERROR(1),
    }
}

fn package_sid(process: HANDLE) -> Result<Option<PackageSid>, WIN32_ERROR> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(win32_from_error)?;
    let sid = package_sid_from_token(token);
    unsafe {
        let _ = CloseHandle(token);
    }
    sid
}

fn package_sid_from_token(token: HANDLE) -> Result<Option<PackageSid>, WIN32_ERROR> {
    let mut length = 0u32;
    let probe = unsafe { GetTokenInformation(token, TokenAppContainerSid, None, 0, &mut length) };
    if probe.is_ok() || length == 0 {
        return Ok(None);
    }
    let mut buffer = vec![0u8; length as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenAppContainerSid,
            Some(buffer.as_mut_ptr().cast()),
            length,
            &mut length,
        )
    }
    .map_err(win32_from_error)?;
    if buffer.len() < std::mem::size_of::<TOKEN_APPCONTAINER_INFORMATION>() {
        return Ok(None);
    }
    let info = unsafe { &*buffer.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>() };
    if info.TokenAppContainer.0.is_null() {
        return Ok(None);
    }
    if unsafe { !IsValidSid(info.TokenAppContainer).as_bool() } {
        return Ok(None);
    }
    copy_sid(info.TokenAppContainer).map(Some)
}

fn win32_from_error(error: windows_core::Error) -> WIN32_ERROR {
    let code = error.code().0 as u32;
    if (code & 0xFFFF_0000) == 0x8007_0000 {
        WIN32_ERROR(code & 0xFFFF)
    } else {
        WIN32_ERROR(code)
    }
}

fn copy_sid(sid: PSID) -> Result<PackageSid, WIN32_ERROR> {
    let len = unsafe { GetLengthSid(sid) };
    if len == 0
        || usize::try_from(len)
            .ok()
            .is_none_or(|value| value > MAX_SID_BYTES)
    {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let mut owned = PackageSid {
        bytes: [0; MAX_SID_BYTES],
        len: u8::try_from(len).map_err(|_| WIN32_ERROR(ERROR_INVALID_PARAMETER))?,
    };
    unsafe { CopySid(len, owned.as_psid_mut(), sid) }.map_err(win32_from_error)?;
    Ok(owned)
}

fn sid_text(sid: &PackageSid) -> Option<String> {
    let mut wide = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(sid.as_psid(), &mut wide) }.is_err() || wide.is_null() {
        return None;
    }
    let text = unsafe { wide.to_string() }.unwrap_or_default();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(wide.0.cast())));
    }
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

struct LocalSid(PSID);

impl Drop for LocalSid {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0 .0.cast())));
            }
        }
    }
}

fn sid_from_text(text: &str) -> Result<LocalSid, WIN32_ERROR> {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sid = PSID(std::ptr::null_mut());
    unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut sid) }.map_err(win32_from_error)?;
    Ok(LocalSid(sid))
}

struct DeviceSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    dacl: *mut ACL,
}

impl Drop for DeviceSecurity {
    fn drop(&mut self) {
        if !self.descriptor.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.descriptor.0)));
            }
        }
    }
}

fn read_device_security() -> Result<DeviceSecurity, WIN32_ERROR> {
    let name = wide_pipe_device();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let result = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut descriptor,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(result);
    }
    Ok(DeviceSecurity { descriptor, dacl })
}

fn device_access(sid: &PackageSid) -> Result<DeviceAccess, WIN32_ERROR> {
    let security = read_device_security()?;
    if security.dacl.is_null() {
        return Ok(DeviceAccess::NullDacl);
    }
    // SAFETY: `dacl` points into `security`'s descriptor, which is alive here.
    unsafe { classify_acl(security.dacl, sid.as_psid()) }
}

fn device_has_marker(sid: &PackageSid) -> bool {
    let Ok(security) = read_device_security() else {
        return false;
    };
    if security.dacl.is_null() {
        return false;
    }
    unsafe { acl_has_marker(security.dacl, sid.as_psid()) }
}

fn add_marker(sid: &PackageSid) -> Result<(), WIN32_ERROR> {
    let security = read_device_security()?;
    if security.dacl.is_null() {
        return Ok(());
    }
    let new_acl = unsafe { rewrite_acl(security.dacl, sid.as_psid(), AclEdit::AddMarker) }?;
    set_device_dacl(security.descriptor, new_acl.as_ptr())
}

fn revoke_recorded_sid(name: &str) -> Result<(), WIN32_ERROR> {
    if !is_container_package_sid(name) {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let sid = sid_from_text(name)?;
    let security = read_device_security()?;
    if security.dacl.is_null() || !unsafe { acl_has_marker(security.dacl, sid.0) } {
        return Ok(());
    }
    let new_acl = unsafe { rewrite_acl(security.dacl, sid.0, AclEdit::RemoveOneMarker) }?;
    set_device_dacl(security.descriptor, new_acl.as_ptr())
}

fn set_device_dacl(descriptor: PSECURITY_DESCRIPTOR, dacl: *const ACL) -> Result<(), WIN32_ERROR> {
    let mut control = 0u16;
    let mut revision = 0u32;
    // Keep SE_DACL_PROTECTED. Writing the DACL without it clears that bit and
    // the restored descriptor no longer matches the device's original form.
    unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }
        .map_err(win32_from_error)?;
    let information = if control & SE_DACL_PROTECTED.0 != 0 {
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    let name = wide_pipe_device();
    let result = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            information,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    if result == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(result)
    }
}

/// # Safety
/// `acl` must point at a valid ACL for the duration of the call, and `sid`
/// must be a valid SID.
unsafe fn classify_acl(acl: *const ACL, sid: PSID) -> Result<DeviceAccess, WIN32_ERROR> {
    let aces = unsafe { sid_aces(acl, sid) }?;
    if aces.deny & PIPE_CREATE_MASK != 0 {
        return Ok(DeviceAccess::DenyBlocks);
    }
    if aces.allow & PIPE_CREATE_MASK == PIPE_CREATE_MASK {
        Ok(DeviceAccess::Sufficient {
            marker: aces.marker,
        })
    } else {
        Ok(DeviceAccess::Insufficient {
            marker: aces.marker,
        })
    }
}

/// # Safety
/// `acl` must point at a valid ACL for the duration of the call, and `sid`
/// must be a valid SID.
unsafe fn acl_has_marker(acl: *const ACL, sid: PSID) -> bool {
    unsafe { sid_aces(acl, sid) }.is_ok_and(|aces| aces.marker)
}

/// # Safety
/// `acl` must point at a valid ACL for the duration of the call, and `sid`
/// must be a valid SID.
unsafe fn sid_aces(acl: *const ACL, sid: PSID) -> Result<SidAces, WIN32_ERROR> {
    let mut info = ACL_SIZE_INFORMATION::default();
    unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
            AclSizeInformation,
        )
    }
    .map_err(win32_from_error)?;
    let sid_len = unsafe { GetLengthSid(sid) } as usize;
    let mut aces = SidAces {
        allow: 0,
        deny: 0,
        marker: false,
    };
    for index in 0..info.AceCount {
        let mut ace = std::ptr::null_mut();
        unsafe { GetAce(acl, index, &mut ace) }.map_err(win32_from_error)?;
        if ace.is_null() {
            return Err(WIN32_ERROR(ERROR_INVALID_ACL));
        }
        let header = unsafe { &*ace.cast::<AceHeader>() };
        let ace_size = usize::from(header.ace_size);
        if ace_size < 4 {
            return Err(WIN32_ERROR(ERROR_INVALID_ACL));
        }
        if header.ace_type != ACCESS_ALLOWED_ACE_TYPE && header.ace_type != ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        if header.ace_flags & INHERIT_ONLY_FLAG != 0 || ace_size < 8 + sid_len {
            continue;
        }
        let mask = unsafe { ace.cast::<u8>().add(4).cast::<u32>().read_unaligned() };
        let ace_sid = PSID(unsafe { ace.cast::<u8>().add(8).cast() });
        if unsafe { EqualSid(ace_sid, sid) }.is_err() {
            continue;
        }
        if header.ace_type == ACCESS_DENIED_ACE_TYPE {
            aces.deny |= mask;
            continue;
        }
        aces.allow |= mask;
        if header.ace_flags == 0 && mask == PIPE_CREATE_MASK {
            aces.marker = true;
        }
    }
    Ok(aces)
}

struct OwnedAcl {
    bytes: Vec<u64>,
}

impl OwnedAcl {
    fn as_ptr(&self) -> *const ACL {
        self.bytes.as_ptr().cast()
    }

    fn as_mut_ptr(&mut self) -> *mut ACL {
        self.bytes.as_mut_ptr().cast()
    }
}

/// # Safety
/// `acl` must point at a valid ACL for the duration of the call, and `sid`
/// must be a valid SID. The returned ACL owns its bytes and does not borrow
/// `acl` or `sid`.
unsafe fn rewrite_acl(acl: *const ACL, sid: PSID, edit: AclEdit) -> Result<OwnedAcl, WIN32_ERROR> {
    let mut info = ACL_SIZE_INFORMATION::default();
    unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
            AclSizeInformation,
        )
    }
    .map_err(win32_from_error)?;
    if info.AclBytesInUse > MAX_ACL_BYTES {
        return Err(WIN32_ERROR(8));
    }
    let sid_len = unsafe { GetLengthSid(sid) };
    let extra = (8 + sid_len).div_ceil(4) * 4 + 8;
    let byte_len = info.AclBytesInUse.saturating_add(extra).max(8);
    let words = usize::try_from(byte_len)
        .unwrap_or(usize::MAX)
        .div_ceil(8)
        .max(1);
    let mut owned = OwnedAcl {
        bytes: vec![0u64; words],
    };
    unsafe { InitializeAcl(owned.as_mut_ptr(), byte_len, ACL_REVISION) }
        .map_err(win32_from_error)?;
    let mut removed = false;
    for index in 0..info.AceCount {
        let mut ace = std::ptr::null_mut();
        unsafe { GetAce(acl, index, &mut ace) }.map_err(win32_from_error)?;
        if ace.is_null() {
            return Err(WIN32_ERROR(ERROR_INVALID_ACL));
        }
        let header = unsafe { &*ace.cast::<AceHeader>() };
        let ace_size = u32::from(header.ace_size);
        if ace_size < 4 {
            return Err(WIN32_ERROR(ERROR_INVALID_ACL));
        }
        let drop_marker = !removed
            && matches!(edit, AclEdit::RemoveOneMarker)
            && unsafe { ace_is_marker(ace, sid) };
        if drop_marker {
            removed = true;
            continue;
        }
        unsafe { AddAce(owned.as_mut_ptr(), ACL_REVISION, u32::MAX, ace, ace_size) }
            .map_err(win32_from_error)?;
    }
    if matches!(edit, AclEdit::AddMarker) {
        unsafe {
            AddAccessAllowedAceEx(
                owned.as_mut_ptr(),
                ACL_REVISION,
                NO_INHERITANCE,
                PIPE_CREATE_MASK,
                sid,
            )
        }
        .map_err(win32_from_error)?;
    }
    Ok(owned)
}

/// # Safety
/// `ace` must point at an ACE whose recorded size is at least 4 bytes, and
/// `sid` must be a valid SID.
unsafe fn ace_is_marker(ace: *mut core::ffi::c_void, sid: PSID) -> bool {
    let header = unsafe { &*ace.cast::<AceHeader>() };
    let ace_size = usize::from(header.ace_size);
    if header.ace_type != ACCESS_ALLOWED_ACE_TYPE || header.ace_flags != 0 || ace_size < 8 {
        return false;
    }
    let mask = unsafe { ace.cast::<u8>().add(4).cast::<u32>().read_unaligned() };
    if mask != PIPE_CREATE_MASK {
        return false;
    }
    let sid_len = unsafe { GetLengthSid(sid) } as usize;
    if ace_size < 8 + sid_len {
        return false;
    }
    let ace_sid = PSID(unsafe { ace.cast::<u8>().add(8).cast() });
    unsafe { EqualSid(ace_sid, sid) }.is_ok()
}

fn wide_pipe_device() -> Vec<u16> {
    PIPE_DEVICE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        add_holder, parse_holder_table, plan, release_holder, rewrite_acl, save_table_in, sid_aces,
        sid_from_text, sweep_dead, AclEdit, DeviceAccess, GrantPlan, Holder, HolderTable,
        PIPE_CREATE_MASK,
    };
    use windows::Win32::Security::{
        AddAccessAllowedAceEx, AddAccessDeniedAceEx, InitializeAcl, ACL, ACL_REVISION,
        INHERIT_ONLY_ACE, NO_INHERITANCE, PSID,
    };
    use windows::Win32::Storage::FileSystem::{FILE_READ_DATA, FILE_WRITE_DATA};

    fn test_sid(text: &str) -> super::LocalSid {
        sid_from_text(text).expect("sid")
    }

    fn fresh_acl(bytes: u32) -> (Vec<u64>, *mut ACL) {
        let words = usize::try_from(bytes).unwrap_or(usize::MAX).div_ceil(8);
        let mut buffer = vec![0u64; words.max(1)];
        let acl = buffer.as_mut_ptr().cast();
        unsafe { InitializeAcl(acl, bytes, ACL_REVISION) }.expect("acl");
        (buffer, acl)
    }

    fn allow(acl: *mut ACL, sid: PSID, flags: windows::Win32::Security::ACE_FLAGS, mask: u32) {
        unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, flags, mask, sid) }.expect("allow");
    }

    fn deny(acl: *mut ACL, sid: PSID, mask: u32) {
        unsafe { AddAccessDeniedAceEx(acl, ACL_REVISION, NO_INHERITANCE, mask, sid) }
            .expect("deny");
    }

    fn access_of(acl: *const ACL, sid: PSID) -> DeviceAccess {
        let aces = unsafe { sid_aces(acl, sid) }.expect("aces");
        if aces.deny & PIPE_CREATE_MASK != 0 {
            DeviceAccess::DenyBlocks
        } else if aces.allow & PIPE_CREATE_MASK == PIPE_CREATE_MASK {
            DeviceAccess::Sufficient {
                marker: aces.marker,
            }
        } else {
            DeviceAccess::Insufficient {
                marker: aces.marker,
            }
        }
    }

    fn masks_for(acl: *const ACL, sid: PSID) -> (u32, u32, bool) {
        let aces = unsafe { sid_aces(acl, sid) }.expect("aces");
        (aces.allow, aces.deny, aces.marker)
    }

    #[test]
    fn partial_or_inherit_only_allow_does_not_count_as_pipe_access() {
        let sid = test_sid("S-1-5-21-1-2-3-1001");
        let (buffer, acl) = fresh_acl(2048);
        allow(acl, sid.0, NO_INHERITANCE, FILE_WRITE_DATA.0);
        assert_eq!(
            access_of(acl, sid.0),
            DeviceAccess::Insufficient { marker: false }
        );
        allow(acl, sid.0, INHERIT_ONLY_ACE, PIPE_CREATE_MASK);
        assert_eq!(
            access_of(acl, sid.0),
            DeviceAccess::Insufficient { marker: false }
        );
        drop(buffer);
    }

    #[test]
    fn deny_entry_blocks_pipe_access_when_an_allow_is_also_present() {
        let sid = test_sid("S-1-5-21-1-2-3-1001");
        let (buffer, acl) = fresh_acl(2048);
        deny(acl, sid.0, FILE_READ_DATA.0);
        allow(acl, sid.0, NO_INHERITANCE, PIPE_CREATE_MASK);
        assert_eq!(access_of(acl, sid.0), DeviceAccess::DenyBlocks);
        drop(buffer);
    }

    #[test]
    fn rewrite_removes_only_the_marker_entry() {
        let sid = test_sid("S-1-5-21-1-2-3-1001");
        let other = test_sid("S-1-5-21-1-2-3-1002");
        let (buffer, acl) = fresh_acl(4096);
        allow(acl, other.0, NO_INHERITANCE, PIPE_CREATE_MASK);
        deny(acl, sid.0, FILE_READ_DATA.0);
        allow(acl, sid.0, NO_INHERITANCE, FILE_WRITE_DATA.0);
        assert_eq!(access_of(acl, sid.0), DeviceAccess::DenyBlocks);

        let added = unsafe { rewrite_acl(acl, sid.0, AclEdit::AddMarker) }.expect("add");
        assert_eq!(access_of(added.as_ptr(), sid.0), DeviceAccess::DenyBlocks);
        let (allow_mask, deny_mask, marker) = masks_for(added.as_ptr(), sid.0);
        assert_eq!(allow_mask & PIPE_CREATE_MASK, PIPE_CREATE_MASK);
        assert_eq!(allow_mask & FILE_WRITE_DATA.0, FILE_WRITE_DATA.0);
        assert_eq!(deny_mask, FILE_READ_DATA.0);
        assert!(marker);
        let (other_allow, other_deny, _) = masks_for(added.as_ptr(), other.0);
        assert_eq!(other_allow & PIPE_CREATE_MASK, PIPE_CREATE_MASK);
        assert_eq!(other_deny, 0);

        let removed = unsafe { rewrite_acl(added.as_ptr(), sid.0, AclEdit::RemoveOneMarker) }
            .expect("remove");
        let (allow_mask, deny_mask, marker) = masks_for(removed.as_ptr(), sid.0);
        assert_eq!(allow_mask, FILE_WRITE_DATA.0);
        assert_eq!(deny_mask, FILE_READ_DATA.0);
        assert!(!marker);
        let (other_allow, _, _) = masks_for(removed.as_ptr(), other.0);
        assert_eq!(other_allow & PIPE_CREATE_MASK, PIPE_CREATE_MASK);
        drop(buffer);
    }

    #[test]
    fn exact_marker_is_sufficient_and_a_wider_allow_is_not_a_marker() {
        let sid = test_sid("S-1-5-21-1-2-3-1001");
        let (buffer, acl) = fresh_acl(2048);
        allow(
            acl,
            sid.0,
            NO_INHERITANCE,
            PIPE_CREATE_MASK | FILE_WRITE_DATA.0,
        );
        assert_eq!(
            access_of(acl, sid.0),
            DeviceAccess::Sufficient { marker: false }
        );
        let (marker_acl, marker_ptr) = fresh_acl(2048);
        allow(marker_ptr, sid.0, NO_INHERITANCE, PIPE_CREATE_MASK);
        assert_eq!(
            access_of(marker_ptr, sid.0),
            DeviceAccess::Sufficient { marker: true }
        );
        drop(buffer);
        drop(marker_acl);
    }

    #[test]
    fn plan_does_not_adopt_an_entry_this_process_did_not_record() {
        assert_eq!(
            plan(DeviceAccess::Sufficient { marker: true }, false),
            GrantPlan::Skip
        );
        assert_eq!(
            plan(DeviceAccess::Sufficient { marker: true }, true),
            GrantPlan::TrackOnly
        );
        assert_eq!(
            plan(DeviceAccess::Sufficient { marker: false }, true),
            GrantPlan::Skip
        );
        assert_eq!(
            plan(DeviceAccess::Insufficient { marker: false }, false),
            GrantPlan::AddAceAndTrack
        );
        assert_eq!(plan(DeviceAccess::DenyBlocks, true), GrantPlan::Skip);
        assert_eq!(plan(DeviceAccess::NullDacl, true), GrantPlan::Skip);
    }

    #[test]
    fn last_live_holder_is_the_one_that_revokes() {
        let mut table = HolderTable {
            owned: true,
            holders: vec![Holder {
                pid: 10,
                creation: 5,
                count: 2,
            }],
        };
        assert!(!release_holder(&mut table, 10, 5));
        assert!(release_holder(&mut table, 10, 5));
        assert!(table.holders.is_empty());

        add_holder(&mut table, 10, 5);
        add_holder(&mut table, 11, 6);
        assert!(!sweep_dead(&mut table, |pid, _| pid == 11));
        assert_eq!(table.holders.len(), 1);
        assert!(sweep_dead(&mut table, |_, _| false));
    }

    #[test]
    fn holder_record_rejects_a_damaged_line_and_round_trips() {
        assert!(parse_holder_table("nope\n").is_err());
        assert!(parse_holder_table("owned\n0 1 1\n").is_err());
        assert!(parse_holder_table("owned\n4 5 0\n").is_err());
        let table = HolderTable {
            owned: true,
            holders: vec![Holder {
                pid: 4,
                creation: 9,
                count: 2,
            }],
        };
        assert_eq!(parse_holder_table(&table.to_text()).expect("parse"), table);

        let dir = tempfile::tempdir().expect("temp");
        let name = "S-1-15-2-111-222";
        save_table_in(dir.path(), name, &table).expect("save");
        let replacement = HolderTable::default();
        save_table_in(dir.path(), name, &replacement).expect("replace");
        let loaded = std::fs::read_to_string(dir.path().join(name)).expect("read");
        assert_eq!(parse_holder_table(&loaded).expect("parse"), replacement);
        assert!(!dir.path().join(format!("{name}.tmp")).exists());
    }

    #[test]
    fn invalid_process_reports_a_launch_warning() {
        use crate::mxc_common::logger::{Logger, Mode};
        use windows::Win32::Foundation::HANDLE;

        let mut logger = Logger::new(Mode::Buffer);
        let grant = super::grant_for_process(HANDLE::default(), &mut logger);
        assert!(grant.is_none());
        assert!(logger
            .warnings()
            .iter()
            .any(|line| line.starts_with("named-pipe device grant skipped")));
    }
}
