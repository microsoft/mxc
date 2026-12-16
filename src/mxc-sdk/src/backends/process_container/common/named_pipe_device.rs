// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Package-SID access on the named-pipe device for one ProcessContainer.
//!
//! `CreatePipe` creates `\\.\pipe\Win32Pipes.<pid>.<n>`. That name is not
//! under the package directory, so a container token whose SID is absent from
//! the device DACL is denied before the pipe exists. The grant is that SID
//! only, for the life of the sandboxes that share it. A null SID, a
//! well-known group, and a device the host cannot edit leave the DACL as it
//! was. The session object directory is not modified.

use std::fmt::Write;
use std::sync::Mutex;

use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, WIN32_ERROR};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    AclSizeInformation, CopySid, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetTokenInformation, IsValidSid, TokenAppContainerSid, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_APPCONTAINER_INFORMATION,
    TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    FILE_CREATE_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, SYNCHRONIZE,
};
use windows::Win32::System::Threading::OpenProcessToken;
use windows_core::{PCWSTR, PWSTR};

use crate::backend_modules::process_container_object_namespace::is_container_package_sid;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// `SECURITY_MAX_SID_SIZE`.
const MAX_SID_BYTES: usize = 68;
const PIPE_DEVICE: &str = "\\\\.\\pipe";

const PIPE_CREATE_MASK: u32 = FILE_CREATE_PIPE_INSTANCE.0
    | FILE_READ_DATA.0
    | FILE_WRITE_DATA.0
    | FILE_READ_ATTRIBUTES.0
    | FILE_WRITE_ATTRIBUTES.0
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

struct GrantEntry {
    sid: PackageSid,
    holders: usize,
}

fn grants() -> &'static Mutex<Vec<GrantEntry>> {
    static GRANTS: Mutex<Vec<GrantEntry>> = Mutex::new(Vec::new());
    &GRANTS
}

fn lock_grants() -> std::sync::MutexGuard<'static, Vec<GrantEntry>> {
    grants()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Removes the package-SID pipe grant when the last holder exits.
pub(crate) struct PipeDeviceGrant {
    sid: PackageSid,
}

impl Drop for PipeDeviceGrant {
    fn drop(&mut self) {
        let mut table = lock_grants();
        let Some(index) = table.iter().position(|entry| entry.sid == self.sid) else {
            return;
        };
        if table[index].holders > 1 {
            table[index].holders -= 1;
            return;
        }
        table.remove(index);
        drop(table);
        if let Err(error) = change_device_ace(&self.sid, false) {
            // The process is already gone. A later launch must still start if
            // this ACE cannot be removed.
            crate::learning_mode_core::capture_output::write_stderr_line_best_effort(format_args!(
                "named-pipe device grant could not be removed (Win32 error {})",
                error.0
            ));
        }
    }
}

/// Grant `process`'s package SID create access on the named-pipe device.
///
/// Returns `None` when there is nothing to undo: the token has no package
/// SID, the SID is a well-known group, the device already allows it, or the
/// host cannot edit the device.
pub(crate) fn grant_for_process(
    process: HANDLE,
    logger: &mut dyn Write,
) -> Option<PipeDeviceGrant> {
    let sid = match package_sid(process) {
        Ok(Some(sid)) => sid,
        Ok(None) => return None,
        Err(error) => {
            let _ = writeln!(
                logger,
                "named-pipe device grant skipped (Win32 error {})",
                error.0
            );
            return None;
        }
    };
    if !sid_is_package(&sid) {
        let _ = writeln!(
            logger,
            "named-pipe device grant skipped because the token SID is not a package SID"
        );
        return None;
    }

    let mut table = lock_grants();
    if let Some(entry) = table.iter_mut().find(|entry| entry.sid == sid) {
        entry.holders += 1;
        return Some(PipeDeviceGrant { sid });
    }
    match device_allows_sid(&sid) {
        Ok(true) => return None,
        Ok(false) => {}
        Err(error) => {
            let _ = writeln!(
                logger,
                "named-pipe device grant skipped (Win32 error {})",
                error.0
            );
            return None;
        }
    }
    if let Err(error) = change_device_ace(&sid, true) {
        let _ = writeln!(
            logger,
            "named-pipe device grant skipped (Win32 error {})",
            error.0
        );
        return None;
    }
    table.push(GrantEntry {
        sid: sid.clone(),
        holders: 1,
    });
    Some(PipeDeviceGrant { sid })
}

fn package_sid(process: HANDLE) -> Result<Option<PackageSid>, WIN32_ERROR> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
        .map_err(|error| win32_from_error(&error))?;
    let sid = package_sid_from_token(token);
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(token);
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
    .map_err(|error| win32_from_error(&error))?;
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

fn win32_from_error(error: &windows_core::Error) -> WIN32_ERROR {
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
        return Err(WIN32_ERROR(87));
    }
    let mut owned = PackageSid {
        bytes: [0; MAX_SID_BYTES],
        len: u8::try_from(len).map_err(|_| WIN32_ERROR(87))?,
    };
    unsafe { CopySid(len, owned.as_psid_mut(), sid) }.map_err(|error| win32_from_error(&error))?;
    Ok(owned)
}

fn sid_is_package(sid: &PackageSid) -> bool {
    let mut wide = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(sid.as_psid(), &mut wide) }.is_err() {
        return false;
    }
    let text = unsafe { wide.to_string() }.unwrap_or_default();
    if !wide.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(wide.0.cast())));
        }
    }
    is_container_package_sid(&text)
}

struct DeviceSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    dacl: *mut windows::Win32::Security::ACL,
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

fn device_allows_sid(sid: &PackageSid) -> Result<bool, WIN32_ERROR> {
    let security = read_device_security()?;
    if security.dacl.is_null() {
        // A null DACL allows every caller. Replacing it would remove that.
        return Ok(true);
    }
    Ok(unsafe { acl_allows_sid(security.dacl, sid.as_psid()) })
}

unsafe fn acl_allows_sid(acl: *const windows::Win32::Security::ACL, sid: PSID) -> bool {
    let mut info = ACL_SIZE_INFORMATION::default();
    if GetAclInformation(
        acl,
        (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
        u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
        AclSizeInformation,
    )
    .is_err()
    {
        return false;
    }
    let sid_len = GetLengthSid(sid);
    for index in 0..info.AceCount {
        let mut ace = std::ptr::null_mut();
        if GetAce(acl, index, &mut ace).is_err() || ace.is_null() {
            continue;
        }
        let header = &*ace.cast::<AceHeader>();
        let ace_size = usize::from(header.ace_size);
        if header.ace_type != ACCESS_ALLOWED_ACE_TYPE || ace_size < 8 + sid_len as usize {
            continue;
        }
        let ace_sid = PSID(ace.cast::<u8>().add(8).cast());
        if EqualSid(ace_sid, sid).is_ok() {
            return true;
        }
    }
    false
}

fn change_device_ace(sid: &PackageSid, grant: bool) -> Result<(), WIN32_ERROR> {
    let security = read_device_security()?;
    if security.dacl.is_null() {
        return Ok(());
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: PIPE_CREATE_MASK,
        grfAccessMode: if grant { GRANT_ACCESS } else { REVOKE_ACCESS },
        grfInheritance: windows::Win32::Security::NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: PWSTR(sid.as_psid().0.cast()),
        },
    };
    let mut dacl = std::ptr::null_mut();
    let result =
        unsafe { SetEntriesInAclW(Some(&[entry]), Some(security.dacl.cast_const()), &mut dacl) };
    if result != ERROR_SUCCESS {
        return Err(result);
    }
    let name = wide_pipe_device();
    let result = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl.cast_const()),
            None,
        )
    };
    if !dacl.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(dacl.cast())));
        }
    }
    if result != ERROR_SUCCESS {
        Err(result)
    } else {
        Ok(())
    }
}

fn wide_pipe_device() -> Vec<u16> {
    PIPE_DEVICE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}
