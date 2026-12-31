// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest paths reserved for the Windows Sandbox controller and workload identity.

pub const PAYLOAD: &str = r"C:\Sandbox-Guest";
pub const RENDEZVOUS: &str = r"C:\Sandbox-Rendezvous";
pub const CONTROLLER: &str = r"C:\MxcController";
pub const WORK: &str = r"C:\MxcWorkload";
pub const ACCOUNT: &str = "MxcWorkload";
pub const BINARY: &str = "wxc-windows-sandbox-guest.exe";
pub const STARTUP_ERROR: &str = "startup-error.txt";

/// User mappings must not replace trusted code, account profiles, or launch state.
pub const RESERVED_ROOTS: &[&str] = &[
    PAYLOAD,
    RENDEZVOUS,
    CONTROLLER,
    WORK,
    r"C:\Windows",
    r"C:\Users\WDAGUtilityAccount",
    r"C:\Users\MxcWorkload",
];
