// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[allow(
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types,
    clippy::all
)]
mod bindings;

pub use bindings::*;
pub use windows_core::{NTSTATUS, WIN32_ERROR};

/// Checks a newly returned handle without taking ownership or disturbing last-error.
pub fn check_handle<T>(handle: *mut T) -> windows_core::Result<*mut T> {
    if handle.is_null() || handle as isize == -1 {
        Err(windows_core::Error::from_thread())
    } else {
        Ok(handle)
    }
}
