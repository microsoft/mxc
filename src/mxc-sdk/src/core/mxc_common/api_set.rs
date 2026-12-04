// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows API-set contract helpers.

use windows_core::PCSTR;

windows_core::link!("api-ms-win-core-apiquery-l2-1-0.dll" "system" fn IsApiSetImplemented(contract : PCSTR) -> windows_core::BOOL);

/// Whether Windows implements the named API-set contract.
#[must_use]
pub fn is_api_set_implemented(name: &core::ffi::CStr) -> bool {
    // SAFETY: `CStr` guarantees that `name` is null-terminated.
    unsafe { IsApiSetImplemented(PCSTR(name.as_ptr().cast())).as_bool() }
}
