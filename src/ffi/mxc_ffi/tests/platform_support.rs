// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(target_os = "linux")]
#[path = "../../../mxc-sdk/tests/support/linux_host_tests.rs"]
mod linux_host_tests;

use std::ffi::CStr;

use mxc_ffi::{mxc_platform_support_json, mxc_string_free};

#[test]
fn extern_platform_support_returns_owned_json() {
    #[cfg(target_os = "linux")]
    if !linux_host_tests::enabled() {
        return;
    }

    let support = mxc_platform_support_json();
    assert!(!support.is_null());

    // SAFETY: the entry point returned a valid owned C string.
    let support_json = unsafe { CStr::from_ptr(support) }.to_str().unwrap();
    let support_value: serde_json::Value = serde_json::from_str(support_json).unwrap();
    assert!(support_value.get("isSupported").is_some());
    assert!(support_value.get("availableMethods").is_some());

    // SAFETY: the string is an owned result from the FFI.
    unsafe { mxc_string_free(support) };
}
