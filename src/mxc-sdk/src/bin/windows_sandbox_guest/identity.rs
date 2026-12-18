// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest-local standard account, profile, credentials, and controller protection.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use anyhow::{bail, ensure, Context, Result};
use mxc_sdk::mxc_common::filesystem_security;
use mxc_sdk::windows_sandbox_common::guest_paths;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_NO_SUCH_LOGON_SESSION, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::NetManagement::{
    NetUserAdd, NetUserDel, UF_NORMAL_ACCOUNT, UF_SCRIPT, USER_ACCOUNT_FLAGS, USER_INFO_1,
    USER_PRIV_USER,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    EqualSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsWellKnownSid,
    LogonUserW, LookupPrivilegeNameW, SetKernelObjectSecurity, TokenElevation, TokenGroups,
    TokenIntegrityLevel, TokenLinkedToken, TokenPrivileges, TokenUser, WinBuiltinAdministratorsSid,
    DACL_SECURITY_INFORMATION, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_DELETE_ON_CLOSE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{LoadUserProfileW, UnloadUserProfile, PROFILEINFOW};

pub(crate) fn wide(value: &str) -> Result<Vec<u16>> {
    ensure!(!value.contains('\0'), "Windows argument contains a NUL");
    Ok(value.encode_utf16().chain(Some(0)).collect())
}

pub(crate) fn verify_workload_caller() -> Result<()> {
    let mut token = HANDLE::default();
    // SAFETY: query this process's token and retain its owned handle.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .context("query workload bootstrap identity")?;
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    ensure!(
        TokenInfo::read(raw(&token), TokenElevation)?
            .get::<TOKEN_ELEVATION>()
            .TokenIsElevated
            == 0,
        "workload bootstrap refuses elevated execution"
    );
    Ok(())
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

struct Secret(Vec<u16>);

impl Drop for Secret {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            // SAFETY: each pointer refers to a live, exclusively borrowed element.
            unsafe { ptr::write_volatile(unit, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);

fn workload_launch_access(writable: bool) -> FILE_ACCESS_RIGHTS {
    if writable {
        // Opening a status file through the non-listable parent also needs attribute access.
        FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES
    } else {
        FILE_GENERIC_READ
    }
}

impl Descriptor {
    fn new(sddl: &str) -> Result<Self> {
        let text = wide(sddl)?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: null-terminated input and valid descriptor output.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(text.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .context("construct protected guest ACL")?;
        Ok(Self(descriptor))
    }

    fn create_directory(&self, path: &str) -> Result<()> {
        let name = wide(path)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        };
        // SAFETY: descriptor and path remain live for the atomic directory creation.
        unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes)) }
            .with_context(|| format!("create fresh protected guest directory {path}"))
    }

    fn create_file(&self, path: &Path) -> Result<std::fs::File> {
        let name = wide(&path.to_string_lossy())?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        };
        // SAFETY: the descriptor and terminated path remain live throughout creation.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                Some(&attributes),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE,
                None,
            )
        }
        .with_context(|| format!("create owned workload launch file {path:?}"))?;
        // SAFETY: successful creation returns a uniquely owned file handle.
        Ok(unsafe { std::fs::File::from_raw_handle(handle.0) })
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: conversion allocated this descriptor with LocalAlloc.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

struct TokenInfo(Vec<usize>);

impl TokenInfo {
    fn read(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Self> {
        let mut length = 0;
        // SAFETY: null size probe; the second call validates the resulting buffer.
        unsafe {
            let _ = GetTokenInformation(token, class, None, 0, &mut length);
        }
        ensure!(length > 0, "could not size token information {}", class.0);
        let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        // SAFETY: word-aligned, initialized storage is at least length bytes.
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some(buffer.as_mut_ptr().cast()),
                length,
                &mut length,
            )
        }
        .context("inspect workload token")?;
        Ok(Self(buffer))
    }

    fn get<T>(&self) -> &T {
        assert!(size_of::<T>() <= self.0.len() * size_of::<usize>());
        // SAFETY: callers pair each Windows information class with its documented type.
        unsafe { &*self.0.as_ptr().cast::<T>() }
    }
}

fn sid_string(token: HANDLE) -> Result<String> {
    let info = TokenInfo::read(token, TokenUser)?;
    let mut text = PWSTR::null();
    // SAFETY: TokenUser contains a valid SID for the lifetime of info.
    unsafe { ConvertSidToStringSidW(info.get::<TOKEN_USER>().User.Sid, &mut text) }
        .context("format workload SID")?;
    // SAFETY: conversion returns a null-terminated LocalAlloc buffer.
    let result = unsafe { text.to_string() }.context("decode workload SID");
    unsafe {
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
    }
    result
}

pub(crate) fn protect_controller_process() -> Result<()> {
    let mut token = HANDLE::default();
    // SAFETY: query this process's token and take ownership of the returned handle.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .context("query controller identity")?;
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    ensure!(
        TokenInfo::read(raw(&token), TokenElevation)?
            .get::<TOKEN_ELEVATION>()
            .TokenIsElevated
            != 0,
        "controller mode requires elevation"
    );
    let sid = sid_string(raw(&token))?;
    let descriptor = Descriptor::new(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))?;
    // SAFETY: this process owns its process object and the descriptor lives through the call.
    unsafe { SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor.0) }
        .context("protect controller process authority")
}

pub(crate) struct WorkloadIdentity {
    pub(crate) name: Vec<u16>,
    password: Secret,
    token: OwnedHandle,
    profile: HANDLE,
    environment: *mut c_void,
    _controller_root: filesystem_security::LockedDirectoryPath,
}

impl WorkloadIdentity {
    pub(crate) fn initialize() -> Result<Self> {
        crate::controller::prepare(true)?;
        let controller_root = crate::controller::private_root()?;

        let name = wide(guest_paths::ACCOUNT)?;
        let mut entropy = [0u8; 32];
        getrandom::getrandom(&mut entropy)
            .map_err(|error| anyhow::anyhow!("generate guest workload credential: {error}"))?;
        let mut password = Secret("Mxc!a9-".encode_utf16().collect());
        for byte in &mut entropy {
            for nibble in [*byte >> 4, *byte & 15] {
                password.0.push(b"0123456789abcdef"[nibble as usize] as u16);
            }
            // SAFETY: clear generated secret material after encoding it.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        password.0.push(0);
        let user = USER_INFO_1 {
            usri1_name: PWSTR(name.as_ptr().cast_mut()),
            usri1_password: PWSTR(password.0.as_mut_ptr()),
            usri1_priv: USER_PRIV_USER,
            usri1_flags: UF_SCRIPT | USER_ACCOUNT_FLAGS(UF_NORMAL_ACCOUNT),
            ..Default::default()
        };
        // SAFETY: all string buffers remain live; existing accounts are errors, never reused.
        let status = unsafe {
            NetUserAdd(
                PCWSTR::null(),
                1,
                (&user as *const USER_INFO_1).cast(),
                None,
            )
        };
        ensure!(
            status == 0,
            "create fresh guest workload account failed: {status}"
        );
        let result = Self::logon(name, password, controller_root);
        if result.is_err() {
            let name = wide(guest_paths::ACCOUNT)?;
            // SAFETY: only the account just created by this invocation is removed.
            let status = unsafe { NetUserDel(PCWSTR::null(), PCWSTR(name.as_ptr())) };
            if status != 0 {
                eprintln!("[guest] remove failed-start workload account: {status}");
            }
        }
        result
    }

    fn logon(
        name: Vec<u16>,
        password: Secret,
        controller_root: filesystem_security::LockedDirectoryPath,
    ) -> Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: buffers are null-terminated and contain no embedded NUL.
        unsafe {
            LogonUserW(
                PCWSTR(name.as_ptr()),
                windows::core::w!("."),
                PCWSTR(password.0.as_ptr()),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        }
        .context("log on standard guest workload account")?;
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        let mut identity = Self {
            name,
            password,
            token,
            profile: HANDLE::default(),
            environment: ptr::null_mut(),
            _controller_root: controller_root,
        };
        identity.validate_token(raw(&identity.token))?;
        let sid = sid_string(raw(&identity.token))?;
        Descriptor::new(&format!(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sid})"
        ))?
        .create_directory(guest_paths::WORK)?;
        let mut profile = PROFILEINFOW {
            dwSize: size_of::<PROFILEINFOW>() as u32,
            dwFlags: 1,
            lpUserName: PWSTR(identity.name.as_mut_ptr()),
            ..Default::default()
        };
        // SAFETY: token and account name remain live; returned profile is owned below.
        unsafe { LoadUserProfileW(raw(&identity.token), &mut profile) }
            .context("load standard workload profile")?;
        identity.profile = profile.hProfile;
        // SAFETY: construct an environment from the standard token, without controller inheritance.
        unsafe {
            CreateEnvironmentBlock(&mut identity.environment, Some(raw(&identity.token)), false)
        }
        .context("create standard workload environment")?;
        eprintln!("[guest] standard workload identity initialized: {sid}");
        Ok(identity)
    }

    pub(crate) fn password(&self) -> PCWSTR {
        PCWSTR(self.password.0.as_ptr())
    }

    pub(crate) fn environment(&self) -> *const c_void {
        self.environment.cast_const()
    }

    pub(crate) fn create_launch_file(&self, path: &Path, writable: bool) -> Result<std::fs::File> {
        let sid = sid_string(raw(&self.token))?;
        let access = workload_launch_access(writable);
        Descriptor::new(&format!(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x{:x};;;{sid})",
            access.0
        ))?
        .create_file(path)
    }

    pub(crate) fn validate_process(&self, process: HANDLE) -> Result<()> {
        let mut token = HANDLE::default();
        // SAFETY: process is the retained original handle, not a reopened PID.
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
            .context("inspect suspended workload identity")?;
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        self.validate_token(raw(&token))
    }

    fn validate_token(&self, token: HANDLE) -> Result<()> {
        let expected = TokenInfo::read(raw(&self.token), TokenUser)?;
        let actual = TokenInfo::read(token, TokenUser)?;
        unsafe {
            EqualSid(
                expected.get::<TOKEN_USER>().User.Sid,
                actual.get::<TOKEN_USER>().User.Sid,
            )
        }
        .context("workload token has unexpected SID")?;
        ensure!(
            TokenInfo::read(token, TokenElevation)?
                .get::<TOKEN_ELEVATION>()
                .TokenIsElevated
                == 0,
            "workload token is elevated"
        );
        let groups = TokenInfo::read(token, TokenGroups)?;
        let groups = groups.get::<TOKEN_GROUPS>();
        // SAFETY: Windows returned GroupCount entries in the variable-size token buffer.
        let groups = unsafe {
            std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize)
        };
        for group in groups {
            ensure!(
                !unsafe { IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) }.as_bool(),
                "workload token contains Administrators membership"
            );
        }
        let integrity = TokenInfo::read(token, TokenIntegrityLevel)?;
        let sid = integrity.get::<TOKEN_MANDATORY_LABEL>().Label.Sid;
        // SAFETY: the integrity token information owns a valid SID.
        let level = unsafe {
            let count = *GetSidSubAuthorityCount(sid);
            ensure!(count > 0, "invalid workload integrity SID");
            *GetSidSubAuthority(sid, u32::from(count - 1))
        };
        ensure!(level == 8192, "workload token is not medium integrity");
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut length = 0;
        // SAFETY: correctly sized output for TokenLinkedToken.
        match unsafe {
            GetTokenInformation(
                token,
                TokenLinkedToken,
                Some((&mut linked as *mut TOKEN_LINKED_TOKEN).cast()),
                size_of::<TOKEN_LINKED_TOKEN>() as u32,
                &mut length,
            )
        } {
            Ok(()) => {
                let _linked = unsafe { OwnedHandle::from_raw_handle(linked.LinkedToken.0) };
                bail!("workload token has a linked administrator token");
            }
            Err(error) if error.code() == ERROR_NO_SUCH_LOGON_SESSION.to_hresult() => {}
            Err(error) => return Err(error).context("verify workload has no linked token"),
        }
        let privileges = TokenInfo::read(token, TokenPrivileges)?;
        let privileges = privileges.get::<TOKEN_PRIVILEGES>();
        // SAFETY: Windows returned PrivilegeCount entries in the token buffer.
        let privileges = unsafe {
            std::slice::from_raw_parts(
                privileges.Privileges.as_ptr(),
                privileges.PrivilegeCount as usize,
            )
        };
        for privilege in privileges {
            let mut name = [0u16; 128];
            let mut length = name.len() as u32;
            unsafe {
                LookupPrivilegeNameW(
                    PCWSTR::null(),
                    &privilege.Luid,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut length,
                )
            }
            .context("identify workload token privilege")?;
            let name = String::from_utf16(&name[..length as usize])?;
            ensure!(
                matches!(
                    name.as_str(),
                    "SeChangeNotifyPrivilege"
                        | "SeShutdownPrivilege"
                        | "SeUndockPrivilege"
                        | "SeIncreaseWorkingSetPrivilege"
                        | "SeTimeZonePrivilege"
                ),
                "unexpected privilege in workload token: {name}"
            );
        }
        Ok(())
    }
}

impl Drop for WorkloadIdentity {
    fn drop(&mut self) {
        if !self.environment.is_null() {
            if let Err(error) = unsafe { DestroyEnvironmentBlock(self.environment) } {
                eprintln!("[guest] destroy workload environment: {error}");
            }
        }
        if !self.profile.is_invalid() {
            if let Err(error) = unsafe { UnloadUserProfile(raw(&self.token), self.profile) } {
                eprintln!("[guest] unload workload profile: {error}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_arguments_reject_embedded_nul() {
        assert!(wide("safe\0unsafe").is_err());
        assert_eq!(wide("safe").unwrap(), vec![115, 97, 102, 101, 0]);
    }

    #[test]
    fn launch_file_cleanup_deletes_the_owned_file_not_a_replacement_path() {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.unwrap();
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        let sid = sid_string(raw(&token)).unwrap();
        let descriptor = Descriptor::new(&format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("command.json");
        let moved = directory.path().join("original.json");
        let file = descriptor.create_file(&path).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, "replacement").unwrap();
        drop(file);
        assert!(!moved.exists(), "owned file was not deleted on handle close");
        assert_eq!(std::fs::read_to_string(path).unwrap(), "replacement");
    }

    #[test]
    fn write_only_launch_file_supports_worker_status_updates() {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.unwrap();
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        let sid = sid_string(raw(&token)).unwrap();
        let descriptor = Descriptor::new(&format!(
            "D:P(A;;0x{:x};;;{sid})",
            workload_launch_access(true).0
        ))
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status");
        let mut owned = descriptor.create_file(&path).unwrap();
        {
            let mut writer = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            std::io::Write::write_all(&mut writer, b"updated").unwrap();
        }
        assert!(std::fs::File::open(&path).is_err());
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut owned, &mut bytes).unwrap();
        assert_eq!(bytes, b"updated");
        drop(owned);
        assert!(!path.exists());
    }
}
