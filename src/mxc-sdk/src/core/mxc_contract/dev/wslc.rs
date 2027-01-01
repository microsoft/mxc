// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::primitives::OptionalField;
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
}

/// Owner applied to a WSLC named volume's root directory when it is created.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "schema-gen", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamedVolumeOwner {
    /// Linux user ID.
    pub uid: u32,
    /// Linux group ID.
    pub gid: u32,
}

/// A durable WSLC volume, kept in the session store and mounted into the container.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "schema-gen", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamedVolume {
    /// Volume name: at least two characters, a lowercase ASCII letter or digit
    /// first, then lowercase letters, digits, `_`, `.`, or `-`.
    pub name: String,
    /// Absolute mount path inside the container.
    pub container_path: String,
    /// Whether to mount the volume read-only. Defaults to `false`.
    #[serde(default)]
    pub read_only: OptionalField<bool>,
    /// Owner of the volume's root directory, applied only when the volume is
    /// created. Defaults to root.
    #[serde(default)]
    pub owner: OptionalField<NamedVolumeOwner>,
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
    /// Optional durable volumes, created in the store at `storagePath` on
    /// first use. Requires `storagePath`.
    #[serde(default)]
    pub named_volumes: OptionalField<Vec<NamedVolume>>,
}
