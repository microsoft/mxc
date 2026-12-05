// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// NVX-only bindings are checked when the microvm feature is enabled.
#[cfg_attr(not(feature = "microvm"), allow(dead_code))]
#[allow(
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types,
    clippy::all
)]
mod bindings;

pub use bindings::*;

pub const WINTRUST_ACTION_GENERIC_VERIFY_V2: windows_core::GUID =
    windows_core::GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);
