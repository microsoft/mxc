// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows Sandbox backend — shared code between `wxc-exec`, the
//! `wxc-windows-sandbox-daemon` host process, and the
//! `wxc-windows-sandbox-guest` agent inside the VM.

pub mod auth;
pub mod guest_paths;
pub mod sandbox_protocol;
