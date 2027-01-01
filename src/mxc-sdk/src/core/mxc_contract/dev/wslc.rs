// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::primitives::{IpLiteral, OptionalField};
use std::num::NonZeroU16;

string_enum! {
    /// Transport protocol for a WSLC port mapping.
    #[derive(Debug)]
    pub enum TransportProtocol {
        /// TCP transport.
        Tcp => ["tcp"],
    }
}

/// A host-to-container WSLC port mapping.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "schema-gen", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortMapping {
    /// Non-zero TCP port on the Windows host.
    pub windows_port: NonZeroU16,
    /// Non-zero TCP port inside the container.
    pub container_port: NonZeroU16,
    /// Optional transport protocol. Only TCP is currently supported.
    #[serde(default)]
    pub protocol: OptionalField<TransportProtocol>,
    /// Optional Windows address to listen on. Defaults to `127.0.0.1`.
    #[serde(default)]
    pub windows_address: OptionalField<IpLiteral>,
}

/// One-shot WSLC backend settings.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "schema-gen", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OneShotWslc {
    /// Target operating system inside the container.
    #[serde(default)]
    pub target_os: OptionalField<String>,
    /// Container image reference.
    #[serde(default)]
    pub image: OptionalField<String>,
    /// Path to a local image tarball to import.
    #[serde(default)]
    pub image_tar_path: OptionalField<String>,
    /// Requested virtual CPU count.
    #[serde(default)]
    pub cpu_count: OptionalField<u32>,
    /// Requested memory limit in megabytes.
    #[serde(default)]
    pub memory_mb: OptionalField<u64>,
    /// Whether GPU passthrough is enabled.
    #[serde(default)]
    pub gpu: OptionalField<bool>,
    /// Optional storage path override.
    #[serde(default)]
    pub storage_path: OptionalField<String>,
    /// Optional host-to-container TCP port mappings.
    #[serde(default)]
    pub port_mappings: OptionalField<Vec<PortMapping>>,
}
