// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! WSL Container configuration types.

/// WSL Container settings carried by [`crate::v1::Containment::Wslc`].
///
/// [`Default`] matches the native backend's defaults: the `alpine:latest`
/// image, host-determined CPU/memory, no GPU, and the default store.
///
/// # Network policy
///
/// WSLC accepts the v1 directional network posture. Create-and-run execution
/// enforces egress rules and mixed directional defaults through the built-in
/// proxy. Container lifecycle operations support only all-deny isolation or
/// all-allow bridged networking, and reject any other posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslcConfig {
    /// Container image reference (e.g. `"alpine:latest"`, `"python:3.12"`).
    /// Pulled from its registry when the store misses, unless `image_tar_path`
    /// supplies it or the request's egress default is deny, which refuses the pull.
    pub image: String,
    /// Path to a local tar (a `docker save` archive or a rootfs) imported as
    /// the image.
    ///
    /// The image store is consulted **first**: if `image` is already cached the
    /// tar is skipped entirely, so supplying an updated tar under a name that
    /// is already present runs the stale cached content. Use a new `image` name
    /// (or clear the store) to pick up changed tar contents.
    pub image_tar_path: Option<String>,
    /// vCPUs for the session. `None` lets the host decide.
    pub cpu_count: Option<u32>,
    /// Memory for the session, in MB. `None` lets the host decide.
    pub memory_mb: Option<u64>,
    /// Enable GPU passthrough.
    pub gpu: bool,
    /// Override the WSLC session image-store path. `None` uses the SDK default.
    pub storage_path: Option<String>,
    /// Host → container TCP port forwards, as `(windows_port, container_port)`.
    /// Only TCP is supported (the WSLC runtime returns `E_NOTIMPL` for UDP).
    pub port_mappings: Vec<(u16, u16)>,
    /// Durable volumes mounted into the container. Create-and-run only.
    pub named_volumes: Vec<WslcNamedVolume>,
}

/// A durable volume in the store at `storage_path`, mounted into the container.
///
/// The volume is created the first time a run uses it, as an ext4 disk of up to
/// 128 GiB that grows on use, and its contents survive the container. If
/// `container_path` already has content in the image, Docker copies it into a
/// new, empty volume. The store owns the volume: another store has a different
/// volume of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslcNamedVolume {
    /// Volume name: an ASCII letter or digit, then letters, digits, `_`, `.` or `-`.
    pub name: String,
    /// Absolute path inside the container.
    pub container_path: String,
    /// Mount the volume read-only.
    pub read_only: bool,
    /// `(uid, gid)` that owns the volume's root directory. Applied only when
    /// the volume is created; `None` leaves it owned by root.
    pub owner: Option<(u32, u32)>,
}

impl Default for WslcConfig {
    fn default() -> Self {
        Self {
            image: "alpine:latest".to_string(),
            image_tar_path: None,
            cpu_count: None,
            memory_mb: None,
            gpu: false,
            storage_path: None,
            port_mappings: Vec::new(),
            named_volumes: Vec::new(),
        }
    }
}
