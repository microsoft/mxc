// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reusable configuration DTOs shared by exact-contract adapters and typed SDK
//! builders. These are normalization inputs, not an externally deserializable
//! whole-request contract.

use serde::Serialize;

/// State-aware lifecycle phase.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Provision,
    Start,
    Exec,
    Stop,
    Deprovision,
}

/// Containment backend (abstract intent or concrete backend).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Containment {
    /// OS-native process sandbox (resolved per host).
    Process,
    /// Windows native ProcessContainer (PSEC).
    #[serde(rename = "processcontainer", alias = "appcontainer")]
    ProcessContainer,
    /// VM-class isolation (resolved per host).
    Vm,
    /// Windows Sandbox (experimental).
    WindowsSandbox,
    /// Full Linux container.
    Lxc,
    /// NanVix micro-VM (experimental).
    Microvm,
    /// Hyperlight micro-VM (experimental).
    Hyperlight,
    /// WSL container.
    Wslc,
    /// macOS Seatbelt.
    #[serde(alias = "macos_sandbox")]
    Seatbelt,
    /// Windows IsolationSession.
    IsolationSession,
    /// Unprivileged Linux bubblewrap sandbox.
    Bubblewrap,
    /// Remote Windows 365 container lifecycle operations (experimental).
    W365Agents,
}

impl Containment {
    pub(crate) fn parse_wire_name(value: &str) -> Option<Self> {
        Some(match value {
            "process" => Self::Process,
            "processcontainer" | "appcontainer" => Self::ProcessContainer,
            "vm" => Self::Vm,
            "windows_sandbox" => Self::WindowsSandbox,
            "lxc" => Self::Lxc,
            "microvm" => Self::Microvm,
            "hyperlight" => Self::Hyperlight,
            "wslc" => Self::Wslc,
            "seatbelt" | "macos_sandbox" => Self::Seatbelt,
            "isolation_session" => Self::IsolationSession,
            "bubblewrap" => Self::Bubblewrap,
            "w365_agents" => Self::W365Agents,
            _ => return None,
        })
    }
}

/// Process execution settings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Process {
    /// Command line (or script) to execute.
    pub command_line: Option<String>,
    /// Working directory for the process. When omitted, backends substitute a
    /// directory the sandbox can use rather than inheriting the launcher's cwd:
    /// Windows ProcessContainer picks the first `readwritePaths` entry that is
    /// an existing directory, else the first such `readonlyPaths` entry, else
    /// the system drive root; Seatbelt applies the same precedence with a `/`
    /// fallback; LXC/WSL use the container root; NanVix and Hyperlight reject a
    /// working directory outright. See `docs/schema.md` ("Working Directory").
    pub cwd: Option<String>,
    /// Environment variables as `"KEY=VALUE"` strings.
    ///
    /// Omit the field to give the child the backend's default environment (on
    /// Windows, the user's profile block). Supply it — including as an empty
    /// array — and it is used verbatim; MXC adds nothing to it unless
    /// `inheritDefaultEnv` is set.
    pub env: Option<Vec<String>>,
    /// Start from the backend's default environment and layer `env` on top of
    /// it, rather than replacing it (default false).
    ///
    /// This exists because the default environment is not something a caller
    /// can assemble: on Windows it is the user's profile block, which only the
    /// OS can produce. Entries in `env` override same-named defaults. Has no
    /// effect on backends whose default environment is empty, and none when
    /// `env` is omitted (that already yields the default).
    pub inherit_default_env: Option<bool>,
    /// Wall-clock timeout in milliseconds.
    pub timeout: Option<u32>,
}

/// Container lifecycle settings.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lifecycle {
    /// Destroy the container when the process exits (default true).
    pub destroy_on_exit: Option<bool>,
    /// Preserve the applied policy after exit (default false).
    pub preserve_policy: Option<bool>,
}

/// ProcessContainer-specific settings.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessContainer {
    /// Enforce least-privilege mode.
    pub least_privilege: Option<bool>,
    /// AppContainer learning mode (deny-and-record): failed access checks are
    /// logged for diagnostics while the accesses stay denied; containment is
    /// unchanged. Distinct from the allow-all `permissiveLearningMode`
    /// capability, which is injected internally by the `--audit` CLI flag or
    /// dedicated denial-capture configuration.
    pub learning_mode: Option<bool>,
    /// AppContainer capabilities (e.g. `internetClient`, `registryRead`).
    /// Each array entry must contain exactly one capability name; commas are
    /// rejected because BaseContainer uses commas as its wire delimiter.
    /// `learningModeLogging` and `permissiveLearningMode` are reserved and
    /// rejected here; use `learningMode`, `--audit`, or the dedicated denial
    /// capture configuration instead.
    pub capabilities: Option<Vec<String>>,
    /// Windows denial capture. When present, the runner records the sandboxed
    /// process's access attempts to a learning-mode ETL trace for later
    /// inspection. MXC prefers native PSEC plus V2 Learning Mode when that API
    /// set can fully honor the request. Otherwise it retains the highest
    /// compatible containment tier and uses guarded WPR capture, so
    /// `leastPrivilege` and deny-path policies remain enforced.
    pub capture_denials: Option<CaptureDenials>,
    /// BaseProcessContainer UI settings (Windows).
    pub ui: Option<BaseProcessUi>,
    /// ProcessContainer-specific filesystem configuration.
    pub filesystem: Option<ProcessContainerFilesystem>,
    /// ProcessContainer-specific network configuration.
    pub network: Option<ProcessContainerNetwork>,
    /// Native Windows ProcessContainer service enumeration policy.
    pub services: Option<ProcessContainerServices>,
}

/// Native Windows ProcessContainer service enumeration policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessContainerServices {
    /// Whether to enumerate services visible to the sandbox.
    pub enumerate_visible: Option<bool>,
}

/// ProcessContainer-specific filesystem configuration.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessContainerFilesystem {
    /// Paths the process can query or enumerate without reading file contents.
    pub enumerate_paths: Option<Vec<String>>,
}

/// ProcessContainer-specific network configuration.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessContainerNetwork {
    /// Installed package family name or AppContainer profile allowed to host
    /// the configured loopback proxy.
    pub allowed_proxy_peer: Option<String>,
}

/// Windows denial-capture settings. The presence of the `captureDenials`
/// object enables capture; all fields are optional. Native capture requires
/// the complete compatible PSEC plus V2 Learning Mode API set. Requests that
/// native capture cannot represent use guarded WPR with a compatible
/// AppContainer containment tier.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaptureDenials {
    /// How each ungranted access check is handled while it is recorded. Both
    /// modes log every access the policy does not grant to the ETL trace; the
    /// mode only decides whether that access is blocked or allowed. Defaults to
    /// `block` when omitted.
    pub mode: Option<CaptureDenialsMode>,
    /// Absolute path where the JSON denials output file is written — the
    /// deliverable a consuming application reads to learn what the workload
    /// was denied. It is a single JSON document `{ "denials": [...],
    /// "summary": {...} }`. A per-run identifier (process id plus random
    /// suffix) is inserted into the file stem (e.g. `denials.json` ->
    /// `denials.<run-id>.json`) so concurrent and sequential captures do not
    /// collide; the actual path is reported on stderr. When omitted, MXC
    /// writes it to a managed per-run temporary file and prints its path on
    /// stderr. The parent directory must already exist. (The intermediate ETL
    /// trace is an internal, runner-managed file in a protected per-run
    /// directory. Retained traces use
    /// `%LOCALAPPDATA%\Microsoft\MXC\capture-denials\retained`; non-retained
    /// traces use the system temporary directory.)
    pub output_path: Option<String>,
    /// Keep the sealed ETL trace after analysis and report its path in output
    /// metadata. Defaults to `false`, which deletes the trace after analysis.
    /// Retention requires a terminal wait; abandoning the process handle
    /// deletes the internal trace. If post-seal analysis fails, the failure and
    /// retained path are exposed through `captureDenialsError` output metadata.
    /// Retained traces can contain sensitive resource paths and identifiers.
    /// When any later capture starts, MXC tries to delete retained traces that
    /// are 7 or more days old; move a trace elsewhere to keep it longer.
    pub retain_etl: Option<bool>,
}

/// How `captureDenials` handles each ungranted access check while recording it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureDenialsMode {
    /// `block` — the access stays **denied** and the denial is recorded.
    /// Deny-by-default containment is preserved; this is the safe default.
    Block,
    /// `allow` — the access is **allowed** and recorded (audit mode).
    /// This relaxes deny-by-default for the run, so it is a security-sensitive
    /// choice and the runner emits a security warning.
    Allow,
}

/// BaseProcessContainer UI isolation settings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BaseProcessUi {
    /// UI isolation level.
    pub isolation: Option<UiIsolation>,
    /// Whether desktop system control is allowed.
    pub desktop_system_control: Option<bool>,
    /// System settings access level.
    pub system_settings: Option<UiSystemSettings>,
    /// Whether the IME (Input Method Editor) is allowed.
    pub ime: Option<bool>,
}

/// Desktop UI isolation level.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UiIsolation {
    Desktop,
    Handles,
    Atoms,
    Container,
}

impl UiIsolation {
    /// Lowercase wire-format string matching the schema enum values.
    pub fn as_str(&self) -> &'static str {
        match self {
            UiIsolation::Desktop => "desktop",
            UiIsolation::Handles => "handles",
            UiIsolation::Atoms => "atoms",
            UiIsolation::Container => "container",
        }
    }
}

/// Desktop UI system settings access level.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UiSystemSettings {
    None,
    Parameters,
    Display,
    All,
}

impl UiSystemSettings {
    /// Lowercase wire-format string matching the schema enum values.
    pub fn as_str(&self) -> &'static str {
        match self {
            UiSystemSettings::None => "none",
            UiSystemSettings::Parameters => "parameters",
            UiSystemSettings::Display => "display",
            UiSystemSettings::All => "all",
        }
    }
}

/// LXC container settings.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lxc {
    /// Distribution image (e.g. `alpine`).
    pub distribution: Option<String>,
    /// Distribution release (e.g. `3.23`).
    pub release: Option<String>,
}

/// Filesystem access policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Filesystem {
    /// Paths the process can read and write.
    pub readwrite_paths: Option<Vec<String>>,
    /// Paths the process can read but not write.
    pub readonly_paths: Option<Vec<String>>,
    /// Paths explicitly denied (override broader allow rules).
    pub denied_paths: Option<Vec<String>>,
}

/// Network access policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Network {
    /// Outbound network policy.
    pub egress: Option<NetworkEgress>,
    /// Inbound and host-loopback network policy.
    pub ingress: Option<NetworkIngress>,
}

/// Outbound network policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkEgress {
    /// Action used when no explicit rule matches. Defaults to `deny`.
    pub default: Option<NetworkAction>,
    /// Explicit allow rules.
    pub allow: Option<Vec<NetworkRule>>,
    /// Explicit deny rules. Deny rules take precedence over allow rules.
    pub deny: Option<Vec<NetworkRule>>,
}

/// Inbound and host-loopback network policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkIngress {
    /// Default action for LAN/private-network inbound traffic.
    pub default: Option<NetworkAction>,
    /// Bidirectional host-loopback connectivity action.
    pub host_loopback: Option<NetworkAction>,
}

/// Allow or deny network action.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkAction {
    Allow,
    Deny,
}

/// Outbound network rule.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkRule {
    /// Destination CIDRs. Omission matches both IP families.
    pub to: Option<Vec<NetworkPeer>>,
    /// Destination protocols and ports. Omission matches all.
    pub ports: Option<Vec<NetworkPort>>,
}

/// CIDR network peer.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkPeer {
    /// IPv4 or IPv6 CIDR.
    pub cidr: String,
    /// CIDRs excluded from this peer.
    pub except: Option<Vec<String>>,
}

/// Protocol and destination-port selector.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkPort {
    /// Transport protocol. Defaults to `any`.
    pub protocol: Option<NetworkProtocol>,
    /// Destination port. Omission matches every port.
    pub port: Option<u16>,
    /// Inclusive end of a destination-port range. Requires `port`.
    pub end_port: Option<u16>,
}

/// Transport protocol selector.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProtocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// Runtime values supplied alongside, but separate from, sandbox policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfig {
    /// HTTP/S loopback proxy URL.
    pub network_proxy: Option<String>,
}

/// Cross-platform UI isolation policy.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ui {
    /// Disable all UI access (default true).
    pub disable: Option<bool>,
    /// Clipboard access level.
    pub clipboard: Option<ClipboardPolicy>,
    /// Allow UI injection.
    pub injection: Option<bool>,
}

/// Clipboard access level.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClipboardPolicy {
    None,
    Read,
    Write,
    All,
}

/// macOS Seatbelt backend configuration.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Seatbelt {
    /// Replace the generated profile entirely (advanced/testing escape hatch).
    pub profile_override: Option<String>,
    /// Allow GUI (WindowServer) access.
    pub gui_access: Option<bool>,
    /// Attach the inner process to a nested pty (default true).
    pub nested_pty: Option<bool>,
    /// Allow Keychain access.
    pub keychain_access: Option<bool>,
    /// Additional Mach service global-names the inner process may resolve.
    pub extra_mach_lookups: Option<Vec<String>>,
    /// IOKit user-client class rules (development contract only).
    pub custom_io_kits: Option<SeatbeltCustomRules>,
    /// Mach registration rules (development contract only).
    pub custom_mach_registers: Option<SeatbeltCustomMachRegisters>,
    /// Mach lookup rules (development contract only).
    pub custom_mach_lookups: Option<SeatbeltCustomRules>,
    /// POSIX shared memory rules (development contract only).
    pub custom_posix_shm: Option<SeatbeltCustomPosixShm>,
    /// Seatbelt denial capture (development contract only).
    pub capture_denials: Option<SeatbeltCaptureDenials>,
}

/// Access for names that no Seatbelt custom rule entry matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SeatbeltCustomDefault {
    Allow,
    Deny,
}

/// Seatbelt allow and deny lists for one kind of name.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeatbeltCustomRules {
    /// Defaults to `deny` when omitted.
    pub default: Option<SeatbeltCustomDefault>,
    pub allow: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
}

/// Seatbelt Mach registration rules, by name scope.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeatbeltCustomMachRegisters {
    pub global: Option<SeatbeltCustomRules>,
    pub local: Option<SeatbeltCustomRules>,
}

/// Access to a Seatbelt POSIX shared memory name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SeatbeltPosixShmAccess {
    Deny,
    Read,
    ReadWrite,
    Create,
    Own,
}

/// Seatbelt POSIX shared memory rules, by access.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeatbeltCustomPosixShm {
    /// Defaults to `deny` when omitted.
    pub default: Option<SeatbeltPosixShmAccess>,
    pub read: Option<Vec<String>>,
    pub read_write: Option<Vec<String>>,
    pub create: Option<Vec<String>>,
    pub own: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
}

/// macOS Seatbelt denial-capture settings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeatbeltCaptureDenials {
    /// Defaults to `block` when omitted.
    pub mode: Option<CaptureDenialsMode>,
    /// Absolute path for the JSON denials report; a run id is inserted into
    /// the file stem. Its parent directory must exist.
    pub output_path: Option<String>,
    /// Keep the raw `log stream` trace next to the report. Defaults to `false`.
    pub retain_etl: Option<bool>,
}

/// Telemetry configuration (`telemetry`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Telemetry {
    /// Explicit telemetry opt-in for this invocation. `true` = opt in (still
    /// subject to the user's consent and to administrative policy — it can
    /// never turn telemetry on for someone who has not consented), `false` =
    /// force off, omitted = off.
    pub enabled: Option<bool>,
}

/// Placeholder experimental feature.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestFeature {
    /// Message to log when the feature is applied.
    pub message: Option<String>,
}

/// Windows Sandbox backend config.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsSandbox {
    /// Idle timeout before teardown (ms).
    pub idle_timeout_ms: Option<u32>,
    /// Idle timeout (legacy seconds field).
    pub idle_timeout: Option<u32>,
    /// Daemon named-pipe override.
    pub daemon_pipe_name: Option<String>,
}

/// Hyperlight backend config.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hyperlight {
    /// Guest runtime that `process.commandLine` is source for; `agent` is
    /// the default.
    pub runtime: Option<crate::mxc_common::models::HyperlightRuntime>,
}

/// MicroVM creation settings retained by contract adapters before normalization.
#[derive(Debug, Clone)]
pub(crate) struct MicroVm {
    pub(crate) image: String,
    pub(crate) memory_mib: Option<u32>,
}

/// WSL container backend config.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Wslc {
    /// OS inside the WSL container.
    pub target_os: Option<String>,
    /// Container image reference.
    pub image: Option<String>,
    /// Path to a local image tarball.
    pub image_tar_path: Option<String>,
    /// vCPU count.
    pub cpu_count: Option<u32>,
    /// Memory limit (MB).
    pub memory_mb: Option<u64>,
    /// Enable GPU passthrough.
    pub gpu: Option<bool>,
    /// Storage path override.
    pub storage_path: Option<String>,
    /// Host → container port forwards. Only TCP is currently supported; the
    /// parser rejects `udp` because the WSLC SDK runtime returns `E_NOTIMPL`
    /// for UDP port mappings.
    pub port_mappings: Option<Vec<PortMapping>>,
    /// Durable volumes created in the session store and mounted into the
    /// container. Only the development contract carries them.
    pub named_volumes: Option<Vec<NamedVolume>>,
    /// State-aware provision-phase normalization input constructed from the
    /// exact `wslc.provision` contract. Carries the container-creation knobs for
    /// the state-aware lifecycle; the flat sibling fields above remain the
    /// one-shot surface. Absent on one-shot configs and non-provision phases.
    pub provision: Option<WslcProvisionPhase>,
}

/// Unused partial normalization shape for the WSLc **provision** phase: it
/// carries only the image fields and does not track the exact contract, which
/// also declares `portMappings`. State-aware provisioning builds
/// `models::WslcProvisionConfig` directly, so nothing populates this struct.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WslcProvisionPhase {
    /// Container image reference (e.g. `alpine:latest`). Defaults to
    /// `alpine:latest` when omitted.
    pub image: Option<String>,

    /// Path to a local image tarball to import instead of pulling.
    pub image_tar_path: Option<String>,
}

/// A single host → container port forward retained in normalized WSLC settings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortMapping {
    /// Host (Windows) port.
    pub windows_port: u16,
    /// Container port.
    pub container_port: u16,
    /// Transport protocol for the mapping. Only `tcp` is currently supported.
    pub protocol: Option<TransportProtocol>,
}

/// Port-forward transport protocol. Only `tcp` is currently supported by the
/// vendored WSLC SDK runtime; `udp` is rejected at parse time.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Tcp,
}

/// A WSLC named volume retained in normalized WSLC settings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedVolume {
    /// Volume name in the session store.
    pub name: String,
    /// Absolute mount path inside the container.
    pub container_path: String,
    /// Mount the volume read-only; omitted means read-write.
    pub read_only: Option<bool>,
    /// `(uid, gid)` for the volume's root directory when it is created.
    pub owner: Option<(u32, u32)>,
}

#[cfg(test)]
mod tests {
    use super::Containment;
    use crate::mxc_common::models::ContainmentBackend;

    const BACKENDS: &[ContainmentBackend] = &[
        ContainmentBackend::ProcessContainer,
        ContainmentBackend::Wslc,
        ContainmentBackend::Lxc,
        ContainmentBackend::Hyperlight,
        ContainmentBackend::WindowsSandbox,
        ContainmentBackend::IsolationSession,
        ContainmentBackend::Seatbelt,
        ContainmentBackend::Bubblewrap,
    ];

    #[test]
    fn runtime_backend_names_are_accepted_by_the_raw_containment_parser() {
        for backend in BACKENDS {
            let parsed = Containment::parse_wire_name(backend.wire_name())
                .unwrap_or_else(|| panic!("unrecognized backend name: {}", backend.wire_name()));
            assert_eq!(
                crate::mxc_common::config_parser::map_wire_containment(Some(&parsed)),
                backend.clone(),
                "{backend:?}"
            );
        }
    }
}
