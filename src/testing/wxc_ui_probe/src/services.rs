// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::ffi::c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
    fn OpenServiceW(manager: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn CloseServiceHandle(handle: *mut c_void) -> i32;
}

pub(super) fn probe() -> Result<(), u32> {
    let service: Vec<u16> = "BITS".encode_utf16().chain(Some(0)).collect();
    for (name, access) in [("ENUMERATE", 0x0004), ("CREATE", 0x0002)] {
        // SAFETY: null names select the local active database.
        let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
        report(name, handle)?;
    }
    // SAFETY: null names select the local active database; SC_MANAGER_CONNECT is 1.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), 1) };
    if manager.is_null() {
        // SAFETY: read immediately after the failed manager-open call.
        let error = unsafe { super::GetLastError() };
        if error != 5 {
            return Err(error);
        }
        for name in ["CONFIG", "START", "STOP"] {
            println!("SERVICES_{name}=DENY");
        }
        return Ok(());
    }
    let result = (|| {
        for (name, access) in [("CONFIG", 0x0002), ("START", 0x0010), ("STOP", 0x0020)] {
            // SAFETY: manager is live and service is null-terminated.
            let handle = unsafe { OpenServiceW(manager, service.as_ptr(), access) };
            report(name, handle)?;
        }
        Ok(())
    })();
    // SAFETY: manager is owned by this probe and no longer used.
    unsafe { CloseServiceHandle(manager) };
    result
}

fn report(name: &str, handle: *mut c_void) -> Result<(), u32> {
    if handle.is_null() {
        // SAFETY: read immediately after a failed service API call.
        let error = unsafe { super::GetLastError() };
        if error != 5 {
            return Err(error);
        }
        println!("SERVICES_{name}=DENY");
    } else {
        println!("SERVICES_{name}=ALLOW");
        // Only request access rights; never create or change a host service.
        unsafe { CloseServiceHandle(handle) };
    }
    Ok(())
}
