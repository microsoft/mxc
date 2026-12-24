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
//! recorded under the ProgramData known folder `MXC\named-pipe-grants`.
//! Both that directory and its `MXC` parent are held open without delete
//! sharing, and their security is changed through those handles. Each
//! directory, the lock file, and a holder record are kept only when
//! Administrators or SYSTEM owns it and the DACL allows only those two.
//! A temporary holder file is removed without following a link, then
//! created anew. The lock is taken before either directory DACL is
//! published and before a record is removed. If a record cannot be removed,
//! the store is not used. A release that misses the lock retries, so a live
//! host still drops its count after the last sandbox exits. A launch that
//! finds the package-SID entry already present and cannot record a holder
//! does not start. A later launch drops records whose process has exited
//! and retries a removal that failed. A null device DACL, a deny entry for
//! the package SID or for a group in the child token, and a host that
//! cannot edit the device leave the DACL unchanged. The session object
//! directory is not modified.

use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, FILETIME, HANDLE, HLOCAL, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, GetSecurityInfo,
    SetNamedSecurityInfoW, SetSecurityInfo, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AclSizeInformation, AddAccessAllowedAceEx, AddAce, CopySid, EqualSid, GetAce,
    GetAclInformation, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    InitializeAcl, IsValidSid, TokenAppContainerSid, TokenGroups, ACL, ACL_REVISION,
    ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
    OBJECT_INHERIT_ACE, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS, TOKEN_IMPERSONATE, TOKEN_QUERY,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, LockFileEx, UnlockFileEx, BY_HANDLE_FILE_INFORMATION,
    CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_READ_EA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
    WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::IO::OVERLAPPED;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath, KF_FLAG_DEFAULT};
use windows_core::{PCWSTR, PWSTR};

use crate::backend_modules::process_container_object_namespace::is_container_package_sid;
use crate::mxc_common::com_apartment::ComApartment;
use crate::mxc_common::logger::Logger;
use crate::mxc_common::string_util::CoTaskMemPWSTR;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_FLAG: u8 = 0x08;
/// `ERROR_ACCESS_DENIED`.
const ERROR_ACCESS_DENIED: u32 = 5;
/// `ERROR_INVALID_ACL`.
const ERROR_INVALID_ACL: u32 = 1336;
/// `ERROR_SHARING_VIOLATION`.
const ERROR_SHARING_VIOLATION: u32 = 32;
/// `ERROR_FILE_EXISTS`. `CreateFileW(CREATE_NEW)` returns this when the name is taken.
const ERROR_FILE_EXISTS: u32 = 80;
/// `ERROR_ALREADY_EXISTS`.
const ERROR_ALREADY_EXISTS: u32 = 183;
/// `ERROR_INVALID_PARAMETER`. OpenProcess returns this when the pid is gone.
const ERROR_INVALID_PARAMETER: u32 = 87;
/// `ERROR_LOCK_VIOLATION`.
const ERROR_LOCK_VIOLATION: u32 = 33;
/// `ERROR_PATH_NOT_FOUND`.
const ERROR_PATH_NOT_FOUND: u32 = 3;
/// `STILL_ACTIVE` (`STATUS_PENDING`). `GetExitCodeProcess` returns this while
/// the process is still running.
const STILL_ACTIVE: u32 = 259;
const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
/// Exclusive lock attempts, 50ms apart. A stuck holder must not block launch.
const LOCK_ATTEMPTS: u32 = 40;
/// Release retries for longer than launch. Dropping the count is the only
/// way a live host removes the entry after its last sandbox exits.
const RELEASE_LOCK_ATTEMPTS: u32 = 200;
const LOCK_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);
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
    /// Set only after the holder record is saved. An inactive guard must not
    /// take the holder lock, because the caller may still hold it.
    active: bool,
}

impl Drop for PipeDeviceGrant {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let sid_text = std::mem::take(&mut self.sid_text);
        let pid = self.pid;
        let creation = self.creation;
        if release_persisted(&sid_text, pid, creation, LOCK_ATTEMPTS).is_ok() {
            return;
        }
        log_grant_error("holder lock was not acquired");
        // The host can outlive this sandbox. A later attempt still has to
        // decrement the count; sweep only notices the host pid after exit.
        let _ = std::thread::Builder::new()
            .name("mxc-pipe-release".to_string())
            .spawn(move || {
                if release_persisted(&sid_text, pid, creation, RELEASE_LOCK_ATTEMPTS).is_err() {
                    log_grant_error("holder record could not be released");
                }
            });
    }
}

/// Grant `process`'s package SID create access on the named-pipe device.
///
/// Returns `Ok(None)` when there is nothing to undo: the token has no
/// package SID, the SID is a well-known group, the device already allows
/// it through an entry this process did not add, or the host cannot edit
/// the device. Returns `Err` when the package-SID entry is already present
/// and this launch cannot record a holder. The caller must not resume the
/// child, because the recorded owner's teardown would remove that entry.
pub(crate) fn grant_for_process(
    process: HANDLE,
    logger: &mut Logger,
) -> Result<Option<PipeDeviceGrant>, ()> {
    let sid = match package_sid(process) {
        Ok(Some(sid)) => sid,
        Ok(None) => return Ok(None),
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            return Ok(None);
        }
    };
    let Some(sid_text) = sid_text(&sid).filter(|text| is_container_package_sid(text)) else {
        warn_skip(logger, "token SID is not a package SID");
        return Ok(None);
    };
    let creation = match current_creation() {
        Ok(creation) => creation,
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            return Ok(None);
        }
    };
    let pid = unsafe { GetCurrentProcessId() };
    let lock = match GrantLock::acquire() {
        Ok(lock) => lock,
        Err(error) => return skip_without_holder_table(process, &sid, error, logger),
    };
    sweep_abandoned_in(&lock.root);
    match track_grant(&lock.root, process, &sid, &sid_text, pid, creation, logger) {
        Ok(grant) => Ok(grant),
        Err(TrackFailure::UnrecordedMarker(error)) => {
            warn_skip(
                logger,
                &format!(
                    "holder record could not be saved while a pipe grant is already on the device (Win32 error {})",
                    error.0
                ),
            );
            Err(())
        }
        Err(TrackFailure::Resume(error)) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            Ok(None)
        }
    }
}

/// A missing holder directory must not hide a device that already allows
/// pipe creation, and it must not add an entry that this process cannot
/// record. An entry that is already present can be removed by the process
/// that recorded it, so this launch cannot run without joining that record.
fn skip_without_holder_table(
    process: HANDLE,
    sid: &PackageSid,
    failure: AcquireError,
    logger: &mut Logger,
) -> Result<Option<PipeDeviceGrant>, ()> {
    match device_access(process, sid) {
        Ok(access) if marker_blocks_unrecorded_start(access) => {
            warn_skip(logger, acquire_skip_detail(failure, true));
            Err(())
        }
        Ok(DeviceAccess::DenyBlocks) => {
            warn_skip(logger, "a deny entry blocks pipe creation");
            Ok(None)
        }
        Ok(_) => {
            warn_skip(logger, acquire_skip_detail(failure, false));
            Ok(None)
        }
        Err(error) => {
            warn_skip(logger, &format!("Win32 error {}", error.0));
            Ok(None)
        }
    }
}

fn acquire_skip_detail(failure: AcquireError, marker_present: bool) -> &'static str {
    match (failure, marker_present) {
        (AcquireError::Store, true) => {
            "holder store could not be secured while a pipe grant is already on the device; an elevated host may be required"
        }
        (AcquireError::Lock, true) => {
            "holder table could not be locked while a pipe grant is already on the device"
        }
        (AcquireError::Store, false) => {
            "holder store could not be secured; an elevated host may be required"
        }
        (AcquireError::Lock, false) => "holder table could not be locked",
    }
}

fn marker_blocks_unrecorded_start(access: DeviceAccess) -> bool {
    matches!(
        access,
        DeviceAccess::Sufficient { marker: true } | DeviceAccess::Insufficient { marker: true }
    )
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

fn tracked_grant(sid_text: &str, pid: u32, creation: u64) -> PipeDeviceGrant {
    PipeDeviceGrant {
        sid_text: sid_text.to_string(),
        pid,
        creation,
        active: true,
    }
}

enum TrackFailure {
    /// The device was not changed into a recorded hold. The caller may resume.
    Resume(WIN32_ERROR),
    /// The package-SID entry is already on the device and this launch has no row.
    UnrecordedMarker(WIN32_ERROR),
}

impl TrackFailure {
    #[cfg(test)]
    fn rejects_launch(&self) -> bool {
        matches!(self, Self::UnrecordedMarker(_))
    }
}

fn track_grant(
    dir: &Path,
    process: HANDLE,
    sid: &PackageSid,
    sid_text: &str,
    pid: u32,
    creation: u64,
    logger: &mut Logger,
) -> Result<Option<PipeDeviceGrant>, TrackFailure> {
    let mut table = load_table_in(dir, sid_text).map_err(TrackFailure::Resume)?;
    let access = device_access(process, sid).map_err(TrackFailure::Resume)?;
    if matches!(access, DeviceAccess::DenyBlocks) {
        warn_skip(logger, "a deny entry blocks pipe creation");
        return Ok(None);
    }
    // The caller still holds the holder lock, so the guard cannot be dropped
    // on the skip or failure path.
    match plan(access, table.owned) {
        GrantPlan::Skip => Ok(None),
        GrantPlan::TrackOnly => {
            add_holder(&mut table, pid, creation);
            save_table_in(dir, sid_text, &table).map_err(TrackFailure::UnrecordedMarker)?;
            Ok(Some(tracked_grant(sid_text, pid, creation)))
        }
        GrantPlan::AddAceAndTrack => {
            table.owned = true;
            add_holder(&mut table, pid, creation);
            save_table_in(dir, sid_text, &table).map_err(TrackFailure::Resume)?;
            if let Err(error) = add_marker(sid) {
                if !device_has_marker(sid) {
                    let last = release_holder(&mut table, pid, creation);
                    if last {
                        table.owned = false;
                    }
                    let _ = save_table_in(dir, sid_text, &table);
                    return Err(TrackFailure::Resume(error));
                }
            }
            Ok(Some(tracked_grant(sid_text, pid, creation)))
        }
    }
}

enum AcquireError {
    Lock,
    Store,
}

struct GrantLock {
    file: std::fs::File,
    root: PathBuf,
    /// Directory handles opened before the security write. Dropped after the
    /// lock file so a junction cannot replace either directory mid-update.
    _pins: Vec<PinnedDir>,
}

impl GrantLock {
    fn acquire() -> Result<Self, AcquireError> {
        Self::acquire_for(LOCK_ATTEMPTS)
    }

    fn acquire_for(attempts: u32) -> Result<Self, AcquireError> {
        let (parent, root) = open_grant_dirs().map_err(|_| AcquireError::Store)?;
        let file = lock_trusted_file(&root.path, attempts)?;
        // The lock is held before either directory DACL is published and
        // before records are removed, so another launch cannot write a
        // holder that this cleanup then deletes.
        secure_pinned(&parent).map_err(|_| AcquireError::Store)?;
        secure_pinned(&root).map_err(|_| AcquireError::Store)?;
        reject_foreign_records(&root.path).map_err(|_| AcquireError::Store)?;
        Ok(Self {
            file,
            root: root.path.clone(),
            _pins: vec![parent, root],
        })
    }

    #[cfg(test)]
    fn lock_in_for(dir: &Path, attempts: u32) -> Result<Self, WIN32_ERROR> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(HOLDER_LOCK_NAME))
            .map_err(io_to_win32)?;
        let file = lock_file_retry(file, attempts)?;
        Ok(Self {
            file,
            root: dir.to_path_buf(),
            _pins: Vec::new(),
        })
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

struct PinnedDir {
    file: std::fs::File,
    path: PathBuf,
}

fn open_grant_dirs() -> Result<(PinnedDir, PinnedDir), WIN32_ERROR> {
    let program_data = program_data_dir()?;
    let parent = pin_directory(&program_data.join("MXC"))?;
    let root = pin_directory(&parent.path.join("named-pipe-grants"))?;
    Ok((parent, root))
}

/// Open `path` itself, rejecting a junction. The handle is not opened with
/// delete sharing, so the directory cannot be replaced while it is held.
fn pin_directory(path: &Path) -> Result<PinnedDir, WIN32_ERROR> {
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(io_to_win32(error)),
    }
    let write_access = FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0;
    let file = match open_directory(path, write_access) {
        Ok(file) => file,
        Err(error) if error.0 == ERROR_ACCESS_DENIED => {
            open_directory(path, FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)?
        }
        Err(error) => return Err(error),
    };
    if !directory_handle_is_real(&file)? {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    Ok(PinnedDir {
        file,
        path: path.to_path_buf(),
    })
}

fn open_directory(path: &Path, access: u32) -> Result<std::fs::File, WIN32_ERROR> {
    let wide = wide_path(path);
    // SAFETY: `wide` is NUL-terminated and outlives the call. The reparse
    // flag opens this directory instead of a junction target. Delete sharing
    // is omitted so the name cannot be replaced while the handle is open.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(win32_from_error)?;
    Ok(unsafe { std::fs::File::from_raw_handle(handle.0) })
}

fn directory_handle_is_real(file: &std::fs::File) -> Result<bool, WIN32_ERROR> {
    let info = file_info(file)?;
    Ok(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
        && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
}

fn file_info(file: &std::fs::File) -> Result<BY_HANDLE_FILE_INFORMATION, WIN32_ERROR> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(win32_from_error)?;
    Ok(info)
}

fn secure_pinned(dir: &PinnedDir) -> Result<(), WIN32_ERROR> {
    if handle_is_admin_store(&dir.file)? {
        return Ok(());
    }
    restrict_handle(&dir.file)?;
    if !handle_is_admin_store(&dir.file)? {
        return Err(WIN32_ERROR(ERROR_INVALID_ACL));
    }
    Ok(())
}

/// Publish the admin DACL and drop foreign records. Security changes use the
/// directory handle from `pin_directory`, not a later lookup of the path.
#[cfg(test)]
fn harden_store(parent: &Path, root: &Path) -> Result<(), WIN32_ERROR> {
    let parent = pin_directory(parent)?;
    let root = pin_directory(root)?;
    secure_pinned(&parent)?;
    secure_pinned(&root)?;
    reject_foreign_records(&root.path)
}

fn release_persisted(
    sid_text: &str,
    pid: u32,
    creation: u64,
    attempts: u32,
) -> Result<(), WIN32_ERROR> {
    let lock = GrantLock::acquire_for(attempts).map_err(|_| WIN32_ERROR(ERROR_LOCK_VIOLATION))?;
    sweep_abandoned_in(&lock.root);
    release_one_in(&lock.root, sid_text, pid, creation)
}

fn release_one_in(dir: &Path, sid_text: &str, pid: u32, creation: u64) -> Result<(), WIN32_ERROR> {
    let revoke = persist_holder_release(dir, sid_text, pid, creation)?;
    if !revoke {
        return Ok(());
    }
    if let Err(error) = revoke_recorded_sid(sid_text) {
        log_grant_error(&format!("could not be removed (Win32 error {})", error.0));
        return Ok(());
    }
    let mut table = load_table_in(dir, sid_text)?;
    table.owned = false;
    save_table_in(dir, sid_text, &table)
}

fn persist_holder_release(
    dir: &Path,
    sid_text: &str,
    pid: u32,
    creation: u64,
) -> Result<bool, WIN32_ERROR> {
    let mut table = load_table_in(dir, sid_text)?;
    let revoke = release_holder(&mut table, pid, creation);
    save_table_in(dir, sid_text, &table)?;
    Ok(revoke)
}

fn program_data_dir() -> Result<PathBuf, WIN32_ERROR> {
    let _com = ComApartment::enter().map_err(|_| WIN32_ERROR(1))?;
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` is a pseudo-handle. The token is closed
    // before this function returns.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_IMPERSONATE,
            &mut token,
        )
    }
    .map_err(win32_from_error)?;
    // SAFETY: the folder id is the well-known ProgramData id, and `token` is
    // the process token. The returned path is freed by `CoTaskMemPWSTR`.
    let resolved =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, Some(token)) };
    unsafe {
        let _ = CloseHandle(token);
    }
    let pwstr = resolved.map_err(win32_from_error)?;
    let owned = CoTaskMemPWSTR::new(pwstr.0);
    let text = owned.to_string_lossy();
    if text.is_empty() {
        return Err(WIN32_ERROR(ERROR_PATH_NOT_FOUND));
    }
    Ok(PathBuf::from(text))
}

#[cfg(test)]
fn ensure_real_directory(path: &Path) -> Result<(), WIN32_ERROR> {
    let _pinned = pin_directory(path)?;
    Ok(())
}

#[cfg(test)]
fn admin_store_is_trusted(path: &Path) -> Result<bool, WIN32_ERROR> {
    let file = open_directory(path, FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)?;
    if !directory_handle_is_real(&file)? {
        return Ok(false);
    }
    handle_is_admin_store(&file)
}

unsafe fn descriptor_is_admin_store(
    descriptor: PSECURITY_DESCRIPTOR,
    owner: PSID,
    dacl: *mut ACL,
) -> bool {
    if owner.0.is_null() || dacl.is_null() {
        return false;
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }.is_err() {
        return false;
    }
    if control & SE_DACL_PROTECTED.0 == 0 {
        return false;
    }
    let Ok(admins) = sid_from_text("S-1-5-32-544") else {
        return false;
    };
    let Ok(system) = sid_from_text("S-1-5-18") else {
        return false;
    };
    let owner_ok = unsafe { EqualSid(owner, admins.0) }.is_ok()
        || unsafe { EqualSid(owner, system.0) }.is_ok();
    owner_ok && unsafe { acl_is_admin_or_system(dacl, admins.0, system.0) }.unwrap_or(false)
}

unsafe fn acl_is_admin_or_system(
    acl: *const ACL,
    admins: PSID,
    system: PSID,
) -> Result<bool, WIN32_ERROR> {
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
    if info.AceCount == 0 {
        return Ok(false);
    }
    for index in 0..info.AceCount {
        let mut ace = std::ptr::null_mut();
        unsafe { GetAce(acl, index, &mut ace) }.map_err(win32_from_error)?;
        if ace.is_null() {
            return Err(WIN32_ERROR(ERROR_INVALID_ACL));
        }
        let header = unsafe { &*ace.cast::<AceHeader>() };
        let ace_size = usize::from(header.ace_size);
        if header.ace_type != ACCESS_ALLOWED_ACE_TYPE || ace_size < 8 {
            return Ok(false);
        }
        let mask = unsafe { ace.cast::<u8>().add(4).cast::<u32>().read_unaligned() };
        if mask & FILE_ALL_ACCESS.0 != FILE_ALL_ACCESS.0 {
            return Ok(false);
        }
        let ace_sid = PSID(unsafe { ace.cast::<u8>().add(8).cast() });
        let known = unsafe { EqualSid(ace_sid, admins) }.is_ok()
            || unsafe { EqualSid(ace_sid, system) }.is_ok();
        if !known {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
fn set_admin_store(path: &Path) -> Result<(), WIN32_ERROR> {
    let pinned = pin_directory(path)?;
    secure_pinned(&pinned)
}

fn handle_is_admin_store(file: &std::fs::File) -> Result<bool, WIN32_ERROR> {
    let mut owner = PSID(std::ptr::null_mut());
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let info =
        OBJECT_SECURITY_INFORMATION(OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0);
    // SAFETY: `file` stays open through the call. The descriptor is freed below.
    let result = unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            info,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut descriptor),
        )
    };
    if result != ERROR_SUCCESS {
        return Err(result);
    }
    let trusted = unsafe { descriptor_is_admin_store(descriptor, owner, dacl) };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    Ok(trusted)
}

/// Owner is Administrators or SYSTEM. A user owner keeps `WRITE_DAC` even
/// when the DACL lists only those two identities.
fn restrict_handle(file: &std::fs::File) -> Result<(), WIN32_ERROR> {
    let admins = sid_from_text("S-1-5-32-544")?;
    let system = sid_from_text("S-1-5-18")?;
    let acl = admin_acl(&admins, &system)?;
    let info = OBJECT_SECURITY_INFORMATION(
        OWNER_SECURITY_INFORMATION.0
            | DACL_SECURITY_INFORMATION.0
            | PROTECTED_DACL_SECURITY_INFORMATION.0,
    );
    // SAFETY: `file` stays open. The ACL lives until this returns.
    let result = unsafe {
        SetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            info,
            Some(admins.0),
            None,
            Some(acl.as_ptr()),
            None,
        )
    };
    if result == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(result)
    }
}

fn admin_acl(admins: &LocalSid, system: &LocalSid) -> Result<OwnedAcl, WIN32_ERROR> {
    let byte_len = 512u32;
    let mut owned = OwnedAcl {
        bytes: vec![0u64; usize::try_from(byte_len).unwrap_or(64) / 8],
    };
    unsafe { InitializeAcl(owned.as_mut_ptr(), byte_len, ACL_REVISION) }
        .map_err(win32_from_error)?;
    let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    unsafe {
        AddAccessAllowedAceEx(
            owned.as_mut_ptr(),
            ACL_REVISION,
            inherit,
            FILE_ALL_ACCESS.0,
            admins.0,
        )
    }
    .map_err(win32_from_error)?;
    unsafe {
        AddAccessAllowedAceEx(
            owned.as_mut_ptr(),
            ACL_REVISION,
            inherit,
            FILE_ALL_ACCESS.0,
            system.0,
        )
    }
    .map_err(win32_from_error)?;
    Ok(owned)
}

/// Delete a record this store did not protect. A file that is still present
/// afterwards keeps the store unusable, so a later launch cannot treat it as
/// a trusted `owned` marker. Temporary names are always removed.
fn reject_foreign_records(dir: &Path) -> Result<(), WIN32_ERROR> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => return Err(io_to_win32(error)),
    };
    for entry in entries {
        let entry = entry.map_err(io_to_win32)?;
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name == HOLDER_LOCK_NAME {
            continue;
        }
        let path = entry.path();
        if name.ends_with(".tmp") {
            delete_unfollowed(&path)?;
            if path.exists() {
                return Err(WIN32_ERROR(ERROR_LOCK_VIOLATION));
            }
            continue;
        }
        if !is_container_package_sid(&name) {
            continue;
        }
        if store_file_is_trusted(&path)? {
            continue;
        }
        delete_unfollowed(&path)?;
        if path.exists() {
            return Err(WIN32_ERROR(ERROR_LOCK_VIOLATION));
        }
    }
    Ok(())
}

fn store_file_is_trusted(path: &Path) -> Result<bool, WIN32_ERROR> {
    let file = match open_store_file(path, false) {
        Ok(file) => file,
        Err(error) if missing_file(error) => return Ok(false),
        Err(error) => return Err(error),
    };
    if file_is_reparse(&file)? {
        return Ok(false);
    }
    handle_is_admin_store(&file)
}

fn load_table_in(dir: &Path, name: &str) -> Result<HolderTable, WIN32_ERROR> {
    if !is_container_package_sid(name) {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let file = match open_store_file(&dir.join(name), false) {
        Ok(file) => file,
        Err(error) if missing_file(error) => return Ok(HolderTable::default()),
        Err(error) => return Err(error),
    };
    if file_is_reparse(&file)? {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut &file, &mut text).map_err(io_to_win32)?;
    parse_holder_table(&text)
}

fn remove_record(dir: &Path, name: &str) -> Result<(), WIN32_ERROR> {
    delete_unfollowed(&dir.join(name))
}

fn save_table_in(dir: &Path, name: &str, table: &HolderTable) -> Result<(), WIN32_ERROR> {
    if !is_container_package_sid(name) {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let path = dir.join(name);
    let temporary = dir.join(format!("{name}.tmp"));
    if !table.owned && table.holders.is_empty() {
        delete_unfollowed(&temporary)?;
        return delete_unfollowed(&path);
    }
    // `CREATE_NEW` fails if this name exists, including a pre-seeded link.
    delete_unfollowed(&temporary)?;
    if temporary.exists() {
        return Err(WIN32_ERROR(ERROR_LOCK_VIOLATION));
    }
    write_restricted_file(&temporary, table.to_text().as_bytes())?;
    if path_is_reparse(&path)? {
        delete_unfollowed(&path)?;
        if path.exists() {
            let _ = delete_unfollowed(&temporary);
            return Err(WIN32_ERROR(ERROR_LOCK_VIOLATION));
        }
    }
    if path.exists() {
        let destination = wide_path(&path);
        let replacement = wide_path(&temporary);
        // SAFETY: both paths are NUL-terminated and live for the call. A null
        // backup path asks the API not to leave a third file. The destination
        // was opened above and was not a reparse point.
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
        let _ = delete_unfollowed(&temporary);
        return Err(io_to_win32(error));
    }
    let final_file = open_store_file(&path, true)?;
    if file_is_reparse(&final_file)? {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    restrict_handle(&final_file)
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), WIN32_ERROR> {
    let mut file = create_store_file(path)?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        let _ = delete_unfollowed(path);
        return Err(io_to_win32(error));
    }
    if let Err(error) = restrict_handle(&file) {
        drop(file);
        let _ = delete_unfollowed(path);
        return Err(error);
    }
    Ok(())
}

fn lock_trusted_file(dir: &Path, attempts: u32) -> Result<std::fs::File, AcquireError> {
    for attempt in 0..attempts {
        match prepare_lock_file(dir) {
            Ok(file) => match lock_once(&file) {
                Ok(()) => return Ok(file),
                Err(error)
                    if error.0 == ERROR_LOCK_VIOLATION || error.0 == ERROR_SHARING_VIOLATION =>
                {
                    drop(file);
                    if attempt + 1 == attempts {
                        return Err(AcquireError::Lock);
                    }
                    std::thread::sleep(LOCK_PAUSE);
                }
                Err(_) => return Err(AcquireError::Store),
            },
            Err(AcquireError::Lock) => {
                if attempt + 1 == attempts {
                    return Err(AcquireError::Lock);
                }
                std::thread::sleep(LOCK_PAUSE);
            }
            Err(error) => return Err(error),
        }
    }
    Err(AcquireError::Lock)
}

fn prepare_lock_file(dir: &Path) -> Result<std::fs::File, AcquireError> {
    let path = dir.join(HOLDER_LOCK_NAME);
    match create_store_file(&path) {
        Ok(file) => {
            if restrict_handle(&file).is_err() {
                drop(file);
                let _ = delete_unfollowed(&path);
                return Err(AcquireError::Store);
            }
            Ok(file)
        }
        Err(error) if name_is_taken(error) => open_trusted_lock(&path),
        Err(error) if error.0 == ERROR_SHARING_VIOLATION => Err(AcquireError::Lock),
        Err(_) => Err(AcquireError::Store),
    }
}

fn open_trusted_lock(path: &Path) -> Result<std::fs::File, AcquireError> {
    let file = match open_store_file(path, true) {
        Ok(file) => file,
        Err(error) if error.0 == ERROR_SHARING_VIOLATION => return Err(AcquireError::Lock),
        Err(_) => return Err(AcquireError::Store),
    };
    let reparse = file_is_reparse(&file).map_err(|_| AcquireError::Store)?;
    let trusted = if reparse {
        false
    } else {
        handle_is_admin_store(&file).map_err(|_| AcquireError::Store)?
    };
    if trusted {
        return Ok(file);
    }
    drop(file);
    match delete_unfollowed(path) {
        Ok(()) => {}
        Err(error) if error.0 == ERROR_SHARING_VIOLATION => return Err(AcquireError::Lock),
        Err(_) => return Err(AcquireError::Store),
    }
    if path.exists() {
        return Err(AcquireError::Store);
    }
    let created = match create_store_file(path) {
        Ok(file) => file,
        Err(error) if error.0 == ERROR_SHARING_VIOLATION || name_is_taken(error) => {
            return Err(AcquireError::Lock);
        }
        Err(_) => return Err(AcquireError::Store),
    };
    if restrict_handle(&created).is_err() {
        drop(created);
        let _ = delete_unfollowed(path);
        return Err(AcquireError::Store);
    }
    Ok(created)
}

#[cfg(test)]
fn lock_file_retry(file: std::fs::File, attempts: u32) -> Result<std::fs::File, WIN32_ERROR> {
    let mut last = WIN32_ERROR(ERROR_LOCK_VIOLATION);
    for attempt in 0..attempts {
        match lock_once(&file) {
            Ok(()) => return Ok(file),
            Err(error) => {
                last = error;
                if last.0 != ERROR_LOCK_VIOLATION || attempt + 1 == attempts {
                    return Err(last);
                }
                std::thread::sleep(LOCK_PAUSE);
            }
        }
    }
    Err(last)
}

fn lock_once(file: &std::fs::File) -> Result<(), WIN32_ERROR> {
    let mut overlapped = OVERLAPPED::default();
    // SAFETY: `file` stays open until this guard drops, and `overlapped`
    // outlives this attempt. `LOCKFILE_FAIL_IMMEDIATELY` returns instead of
    // waiting forever.
    unsafe {
        LockFileEx(
            HANDLE(file.as_raw_handle()),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            Some(0),
            1,
            0,
            &mut overlapped,
        )
    }
    .map_err(win32_from_error)
}

fn create_store_file(path: &Path) -> Result<std::fs::File, WIN32_ERROR> {
    let wide = wide_path(path);
    let access = FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | WRITE_DAC.0 | WRITE_OWNER.0;
    // SAFETY: `wide` is NUL-terminated and outlives the call. `CREATE_NEW`
    // does not open an existing name, so a pre-seeded link is left untouched.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(win32_from_error)?;
    Ok(unsafe { std::fs::File::from_raw_handle(handle.0) })
}

fn open_store_file(path: &Path, write: bool) -> Result<std::fs::File, WIN32_ERROR> {
    let wide = wide_path(path);
    let access = if write {
        FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | WRITE_DAC.0 | WRITE_OWNER.0
    } else {
        FILE_GENERIC_READ.0 | READ_CONTROL.0
    };
    // SAFETY: `wide` is NUL-terminated and outlives the call. The reparse
    // flag opens this name instead of a link target.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(win32_from_error)?;
    Ok(unsafe { std::fs::File::from_raw_handle(handle.0) })
}

fn file_is_reparse(file: &std::fs::File) -> Result<bool, WIN32_ERROR> {
    let info = file_info(file)?;
    Ok(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

fn path_is_reparse(path: &Path) -> Result<bool, WIN32_ERROR> {
    match open_store_file(path, false) {
        Ok(file) => return file_is_reparse(&file),
        Err(error) if missing_file(error) => return Ok(false),
        Err(_) => {}
    }
    // A directory junction cannot be opened as a file.
    match open_directory(path, FILE_READ_ATTRIBUTES.0) {
        Ok(file) => file_is_reparse(&file),
        Err(error) if missing_file(error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Remove `path` without following a link. A directory junction is removed
/// as a directory; its target is left in place.
fn delete_unfollowed(path: &Path) -> Result<(), WIN32_ERROR> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            if path_is_reparse(path).unwrap_or(false) {
                match std::fs::remove_dir(path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(io_to_win32(err)),
                }
            } else {
                Err(io_to_win32(error))
            }
        }
    }
}

fn missing_file(error: WIN32_ERROR) -> bool {
    error.0 == 2 || error.0 == ERROR_PATH_NOT_FOUND
}

fn name_is_taken(error: WIN32_ERROR) -> bool {
    error.0 == ERROR_FILE_EXISTS || error.0 == ERROR_ALREADY_EXISTS
}

fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn sweep_abandoned_in(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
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
        let Ok(mut table) = load_table_in(dir, &name) else {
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
        if !table.owned && table.holders.is_empty() {
            if remove_record(dir, &name).is_err() {
                log_grant_error("holder record could not be removed");
            }
            continue;
        }
        if table != before && save_table_in(dir, &name, &table).is_err() {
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
    let mut code = 0u32;
    // A query-only handle cannot be waited on. `GetExitCodeProcess` accepts
    // `PROCESS_QUERY_LIMITED_INFORMATION` and returns `STILL_ACTIVE` until exit.
    let exit_code = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if times.is_err() {
        return true;
    }
    if filetime_u64(&created) != creation {
        return false;
    }
    exit_code.is_err() || code == STILL_ACTIVE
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

fn device_access(process: HANDLE, sid: &PackageSid) -> Result<DeviceAccess, WIN32_ERROR> {
    let security = read_device_security()?;
    if security.dacl.is_null() {
        return Ok(DeviceAccess::NullDacl);
    }
    let groups = enabled_group_sids(process)?;
    // SAFETY: `dacl` points into `security`'s descriptor, which is alive here.
    unsafe {
        classify_acl(security.dacl, sid.as_psid(), |ace_sid| {
            groups
                .iter()
                .any(|group| EqualSid(group.as_psid(), ace_sid).is_ok())
        })
    }
}

fn enabled_group_sids(process: HANDLE) -> Result<Vec<PackageSid>, WIN32_ERROR> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(win32_from_error)?;
    let groups = read_group_sids(token);
    unsafe {
        let _ = CloseHandle(token);
    }
    groups
}

fn read_group_sids(token: HANDLE) -> Result<Vec<PackageSid>, WIN32_ERROR> {
    let mut length = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenGroups, None, 0, &mut length) };
    if length == 0 {
        return Err(WIN32_ERROR(ERROR_INVALID_PARAMETER));
    }
    let mut buffer = vec![0u8; length as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            Some(buffer.as_mut_ptr().cast()),
            length,
            &mut length,
        )
    }
    .map_err(win32_from_error)?;
    let groups = unsafe { &*buffer.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = usize::try_from(groups.GroupCount).unwrap_or(0);
    let entries = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    let mut sids = Vec::new();
    for entry in entries {
        if entry.Attributes & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY) == 0 {
            continue;
        }
        if let Ok(sid) = copy_sid(entry.Sid) {
            sids.push(sid);
        }
    }
    Ok(sids)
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
/// must be a valid SID. `member_of` is called with SIDs inside that ACL.
unsafe fn classify_acl(
    acl: *const ACL,
    sid: PSID,
    mut member_of: impl FnMut(PSID) -> bool,
) -> Result<DeviceAccess, WIN32_ERROR> {
    if unsafe { denied_by_member(acl, &mut member_of)? } {
        return Ok(DeviceAccess::DenyBlocks);
    }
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
/// `acl` must point at a valid ACL for the duration of the call.
unsafe fn denied_by_member(
    acl: *const ACL,
    member_of: &mut impl FnMut(PSID) -> bool,
) -> Result<bool, WIN32_ERROR> {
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
    for index in 0..info.AceCount {
        let mut ace = std::ptr::null_mut();
        unsafe { GetAce(acl, index, &mut ace) }.map_err(win32_from_error)?;
        if ace.is_null() {
            return Err(WIN32_ERROR(ERROR_INVALID_ACL));
        }
        let header = unsafe { &*ace.cast::<AceHeader>() };
        let ace_size = usize::from(header.ace_size);
        if header.ace_type != ACCESS_DENIED_ACE_TYPE
            || header.ace_flags & INHERIT_ONLY_FLAG != 0
            || ace_size < 8
        {
            continue;
        }
        let mask = unsafe { ace.cast::<u8>().add(4).cast::<u32>().read_unaligned() };
        if mask & PIPE_CREATE_MASK == 0 {
            continue;
        }
        let ace_sid = PSID(unsafe { ace.cast::<u8>().add(8).cast() });
        if unsafe { !IsValidSid(ace_sid).as_bool() } {
            continue;
        }
        let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
        if ace_size < 8 + sid_len {
            continue;
        }
        if member_of(ace_sid) {
            return Ok(true);
        }
    }
    Ok(false)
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
        let record = dir.path().join(name);
        if save_table_in(dir.path(), name, &table).is_err() {
            assert!(
                !record.exists() || !super::store_file_is_trusted(&record).unwrap_or(true),
                "an unsecured holder record was left behind"
            );
            return;
        }
        let loaded = std::fs::read_to_string(&record).expect("read");
        assert_eq!(parse_holder_table(&loaded).expect("parse"), table);
        let replacement = HolderTable::default();
        save_table_in(dir.path(), name, &replacement).expect("replace");
        assert!(!record.exists());
        assert!(!dir.path().join(format!("{name}.tmp")).exists());
    }

    #[test]
    fn group_deny_blocks_pipe_creation_for_a_token_member() {
        use windows::Win32::Security::EqualSid;

        let package = test_sid("S-1-15-2-7");
        let everyone = test_sid("S-1-1-0");
        let (buffer, acl) = fresh_acl(2048);
        deny(acl, everyone.0, FILE_READ_DATA.0);
        allow(acl, package.0, NO_INHERITANCE, PIPE_CREATE_MASK);
        let blocked = unsafe {
            super::classify_acl(acl, package.0, |ace_sid| {
                EqualSid(ace_sid, everyone.0).is_ok()
            })
        }
        .expect("classify");
        assert_eq!(blocked, DeviceAccess::DenyBlocks);
        let allowed = unsafe { super::classify_acl(acl, package.0, |_| false) }.expect("classify");
        assert_eq!(allowed, DeviceAccess::Sufficient { marker: true });
        drop(buffer);
    }

    #[test]
    fn inherit_only_group_deny_does_not_block() {
        use windows::Win32::Security::{AddAccessDeniedAceEx, INHERIT_ONLY_ACE};

        let package = test_sid("S-1-15-2-7");
        let everyone = test_sid("S-1-1-0");
        let (buffer, acl) = fresh_acl(2048);
        unsafe {
            AddAccessDeniedAceEx(
                acl,
                ACL_REVISION,
                INHERIT_ONLY_ACE,
                FILE_READ_DATA.0,
                everyone.0,
            )
        }
        .expect("deny");
        allow(acl, package.0, NO_INHERITANCE, PIPE_CREATE_MASK);
        let access = unsafe { super::classify_acl(acl, package.0, |_| true) }.expect("classify");
        assert_eq!(access, DeviceAccess::Sufficient { marker: true });
        drop(buffer);
    }

    #[test]
    fn the_running_process_stays_a_live_holder() {
        use windows::Win32::System::Threading::GetCurrentProcessId;

        let pid = unsafe { GetCurrentProcessId() };
        let creation = super::current_creation().expect("creation");
        assert!(super::holder_is_live(pid, creation));
        assert!(!super::holder_is_live(pid, creation.wrapping_add(1)));
        assert!(!super::holder_is_live(0, creation));
    }

    #[test]
    fn an_inactive_grant_does_not_wait_on_the_holder_lock() {
        let dir = tempfile::tempdir().expect("temp");
        let _lock = super::GrantLock::lock_in_for(dir.path(), super::LOCK_ATTEMPTS).expect("lock");
        let started = std::time::Instant::now();
        drop(super::PipeDeviceGrant {
            sid_text: "S-1-15-2-1".to_string(),
            pid: 1,
            creation: 1,
            active: false,
        });
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn admin_acl_rejects_a_user_trustee() {
        use windows::Win32::Security::{CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE};
        use windows::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

        let admins = test_sid("S-1-5-32-544");
        let system = test_sid("S-1-5-18");
        let user = test_sid("S-1-5-21-1-2-3-1001");
        let (buffer, acl) = fresh_acl(2048);
        let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        allow(acl, admins.0, inherit, FILE_ALL_ACCESS.0);
        allow(acl, system.0, inherit, FILE_ALL_ACCESS.0);
        assert!(unsafe { super::acl_is_admin_or_system(acl, admins.0, system.0) }.expect("acl"));
        allow(acl, user.0, NO_INHERITANCE, FILE_ALL_ACCESS.0);
        assert!(!unsafe { super::acl_is_admin_or_system(acl, admins.0, system.0) }.expect("acl"));
        drop(buffer);
    }

    #[test]
    fn a_reparse_directory_is_rejected() {
        let dir = tempfile::tempdir().expect("temp");
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir(&target).expect("target");
        let linked = std::os::windows::fs::symlink_dir(&target, &link).is_ok()
            || std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .status()
                .is_ok_and(|status| status.success());
        if !linked {
            return;
        }
        assert!(super::ensure_real_directory(&link).is_err());
    }

    #[test]
    fn a_user_directory_is_not_trusted_until_it_is_an_admin_store() {
        let dir = tempfile::tempdir().expect("temp");
        assert!(!super::admin_store_is_trusted(dir.path()).expect("read"));
        match super::set_admin_store(dir.path()) {
            Ok(()) => assert!(
                super::admin_store_is_trusted(dir.path()).expect("re-read"),
                "admin store was not trusted after it was written"
            ),
            // 1307 is ERROR_INVALID_OWNER. A token that cannot assign the
            // Administrators owner fails closed instead of trusting the directory.
            Err(_) => {}
        }
    }

    #[test]
    fn invalid_process_reports_a_launch_warning() {
        use crate::mxc_common::logger::{Logger, Mode};
        use windows::Win32::Foundation::HANDLE;

        let mut logger = Logger::new(Mode::Buffer);
        let grant = super::grant_for_process(HANDLE::default(), &mut logger).expect("no marker");
        assert!(grant.is_none());
        assert!(logger
            .warnings()
            .iter()
            .any(|line| line.starts_with("named-pipe device grant skipped")));
    }

    #[test]
    fn a_marker_without_a_holder_record_rejects_the_launch() {
        assert!(super::marker_blocks_unrecorded_start(
            super::DeviceAccess::Sufficient { marker: true }
        ));
        assert!(super::marker_blocks_unrecorded_start(
            super::DeviceAccess::Insufficient { marker: true }
        ));
        assert!(!super::marker_blocks_unrecorded_start(
            super::DeviceAccess::Sufficient { marker: false }
        ));
        assert!(!super::marker_blocks_unrecorded_start(
            super::DeviceAccess::Insufficient { marker: false }
        ));
        assert!(!super::marker_blocks_unrecorded_start(
            super::DeviceAccess::NullDacl
        ));
        assert!(!super::marker_blocks_unrecorded_start(
            super::DeviceAccess::DenyBlocks
        ));
        assert!(
            super::TrackFailure::UnrecordedMarker(windows::Win32::Foundation::WIN32_ERROR(5))
                .rejects_launch()
        );
        assert!(
            !super::TrackFailure::Resume(windows::Win32::Foundation::WIN32_ERROR(5))
                .rejects_launch()
        );
        let store = super::acquire_skip_detail(super::AcquireError::Store, false);
        let locked = super::acquire_skip_detail(super::AcquireError::Lock, false);
        assert!(store.contains("secured"));
        assert!(store.contains("elevated"));
        assert!(locked.contains("locked"));
        assert!(!locked.contains("secured"));
        assert!(super::acquire_skip_detail(super::AcquireError::Store, true).contains("already"));
    }

    #[test]
    fn releasing_one_hold_persists_while_the_host_is_live() {
        let dir = tempfile::tempdir().expect("temp");
        let name = "S-1-15-2-111-222";
        let table = super::HolderTable {
            owned: true,
            holders: vec![super::Holder {
                pid: 7,
                creation: 8,
                count: 2,
            }],
        };
        if super::save_table_in(dir.path(), name, &table).is_err() {
            let record = dir.path().join(name);
            assert!(
                !record.exists() || !super::store_file_is_trusted(&record).unwrap_or(true),
                "an unsecured holder record was left behind"
            );
            return;
        }
        assert!(super::store_file_is_trusted(&dir.path().join(name)).expect("trust"));
        assert!(!super::persist_holder_release(dir.path(), name, 7, 8).expect("release"));
        let loaded = std::fs::read_to_string(dir.path().join(name)).expect("read");
        let parsed = super::parse_holder_table(&loaded).expect("parse");
        assert_eq!(parsed.holders[0].count, 1);
        assert!(super::persist_holder_release(dir.path(), name, 7, 8).expect("last"));
        let loaded = std::fs::read_to_string(dir.path().join(name)).expect("read");
        let parsed = super::parse_holder_table(&loaded).expect("parse");
        assert!(parsed.holders.is_empty());
        assert!(parsed.owned);
    }

    #[test]
    fn a_busy_lock_unblocks_the_next_attempt() {
        let dir = tempfile::tempdir().expect("temp");
        let held = super::GrantLock::lock_in_for(dir.path(), super::LOCK_ATTEMPTS).expect("lock");
        let path = dir.path().to_path_buf();
        let waiter = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let acquired = super::GrantLock::lock_in_for(&path, 40);
            (acquired.is_ok(), started.elapsed())
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(held);
        let (acquired, elapsed) = waiter.join().expect("waiter");
        assert!(acquired);
        assert!(elapsed >= std::time::Duration::from_millis(150));
    }

    #[test]
    fn a_foreign_holder_file_that_cannot_be_deleted_blocks_the_store() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("S-1-15-2-9-10");
        std::fs::write(&path, b"owned\n").expect("write");
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&path);
        let result = super::reject_foreign_records(dir.path());
        if path.exists() {
            assert!(result.is_err(), "a leftover foreign record was accepted");
        } else {
            assert!(result.is_ok());
        }
        drop(held);
    }

    #[test]
    fn a_user_owned_holder_is_not_trusted() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("S-1-15-2-9-10");
        std::fs::write(&path, b"owned\n").expect("write");
        assert!(!super::store_file_is_trusted(&path).expect("trust"));
    }

    #[test]
    fn a_tmp_junction_is_removed_without_its_target() {
        let dir = tempfile::tempdir().expect("temp");
        let target = dir.path().join("target");
        let link = dir.path().join("S-1-15-2-9-10.tmp");
        std::fs::create_dir(&target).expect("target");
        let marker = target.join("keep.txt");
        std::fs::write(&marker, b"kept").expect("marker");
        let linked = std::os::windows::fs::symlink_dir(&target, &link).is_ok()
            || std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .status()
                .is_ok_and(|status| status.success());
        if !linked {
            return;
        }
        super::delete_unfollowed(&link).expect("delete link");
        assert!(!link.exists());
        assert_eq!(std::fs::read(&marker).expect("marker"), b"kept");
    }

    #[test]
    fn harden_store_rejects_a_parent_it_cannot_protect() {
        let parent = tempfile::tempdir().expect("temp");
        let root = parent.path().join("named-pipe-grants");
        std::fs::create_dir(&root).expect("root");
        match super::harden_store(parent.path(), &root) {
            Ok(()) => {
                assert!(super::admin_store_is_trusted(parent.path()).expect("parent"));
                assert!(super::admin_store_is_trusted(&root).expect("root"));
            }
            Err(_) => {
                assert!(!super::admin_store_is_trusted(parent.path()).expect("parent"));
            }
        }
    }
}
