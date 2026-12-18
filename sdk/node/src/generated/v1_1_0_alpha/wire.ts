// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/* eslint-disable */
/**
 * GENERATED FILE — DO NOT EDIT BY HAND.
 *
 * Emitted from the exact MXC 1.1.0-alpha contract by
 * mxc_schema_gen. This is a drift oracle, not public API, and is not exported
 * from the SDK.
 *
 * Regenerate with:
 *   cargo run --manifest-path src/Cargo.toml -p mxc_schema_gen -- types --version 1.1.0-alpha --out sdk/node/src/generated/v1_1_0_alpha/wire.ts
 */
/**
 * Windows denial-capture settings.
 */
export interface CaptureDenials {
  /**
   * How each ungranted access is handled while it is recorded.
   */
  mode?: CaptureDenialsMode;
  /**
   * Optional destination for the generated denial report.
   */
  outputPath?: string;
  /**
   * Whether to retain the sealed ETL trace after analysis. Retained traces can contain sensitive resource paths and identifiers. When any later capture starts, MXC may delete retained traces that are 7 or more days old; move a trace elsewhere to keep it longer.
   */
  retainEtl?: boolean;
}

export type CaptureDenialsMode = "block" | "allow";

export type DeprovisionPhase = "deprovision";

/**
 * A complete state-aware `deprovision` request.
 */
export interface DeprovisionRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Exact `deprovision` phase marker.
   */
  phase: DeprovisionPhase;
  /**
   * Identifier of the sandbox to deprovision.
   */
  sandboxId: string;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
}

export type DeprovisionSessionPhase = "deprovision-session";

export type ExecPhase = "exec";

/**
 * A complete state-aware `exec` request.
 */
export interface ExecRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Optional per-execution network settings.
   */
  network?: Network;
  /**
   * Exact `exec` phase marker.
   */
  phase: ExecPhase;
  /**
   * Process to execute in the sandbox.
   */
  process: Process;
  /**
   * Optional per-execution runtime values, including the cooperative proxy URL.
   */
  runtimeConfig?: RuntimeConfig;
  /**
   * Identifier of the sandbox to execute in.
   */
  sandboxId: string;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
}

/**
 * Fallback settings accepted for 1.x compatibility and ignored.
 */
export interface Fallback {
  /**
   * Accepted for compatibility and ignored.
   */
  allowDaclMutation?: boolean;
}

/**
 * Filesystem access policy.
 */
export interface Filesystem {
  /**
   * Optional paths denied access.
   */
  deniedPaths?: string[];
  /**
   * Optional paths granted read-only access.
   */
  readonlyPaths?: string[];
  /**
   * Optional paths granted read-write access.
   */
  readwritePaths?: string[];
}

export type HyperlightRuntime = "agent" | "python" | "python-shell" | "node" | "bash" | "dotnet-jit";

export type ImageReference = string;

export type IsolationSessionContainment = "isolation_session";

/**
 * The canonical unrestricted-network posture.
 */
export interface IsolationSessionNetwork {
  /**
   * Required unrestricted outbound posture.
   */
  egress: IsolationSessionNetworkEgress;
  /**
   * Required unrestricted inbound and host-loopback posture.
   */
  ingress: IsolationSessionNetworkIngress;
}

export type IsolationSessionNetworkAllow = "allow";

/**
 * Unrestricted outbound posture.
 */
export interface IsolationSessionNetworkEgress {
  /**
   * Allow outbound traffic by default.
   */
  default: IsolationSessionNetworkAllow;
}

/**
 * Unrestricted inbound and host-loopback posture.
 */
export interface IsolationSessionNetworkIngress {
  /**
   * Allow private-network inbound traffic by default.
   */
  default: IsolationSessionNetworkAllow;
  /**
   * Allow bidirectional host-loopback connectivity.
   */
  hostLoopback: IsolationSessionNetworkAllow;
}

/**
 * IsolationSession settings accepted during provisioning.
 */
export interface IsolationSessionProvision {
  /**
   * Optional application identifier carried by the sandbox identity.
   */
  appId?: string;
}

/**
 * A complete state-aware `provision` request for IsolationSession.
 *
 * The backend cannot restrict networking, so `network` is required and must describe its actual unrestricted posture through the standard directional all-allow shape.
 */
export interface IsolationSessionProvisionRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Exact `isolation_session` containment marker.
   */
  containment: IsolationSessionContainment;
  /**
   * Optional IsolationSession provision settings.
   */
  isolationSession?: StateAwareIsolationSession;
  /**
   * Required unrestricted network posture.
   */
  network: IsolationSessionNetwork;
  /**
   * Exact `provision` phase marker.
   */
  phase: ProvisionPhase;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
}

/**
 * Container lifecycle settings.
 */
export interface Lifecycle {
  /**
   * Whether to destroy the container when execution ends.
   */
  destroyOnExit?: boolean;
  /**
   * Whether to preserve applied policy after execution ends.
   */
  preservePolicy?: boolean;
}

/**
 * Linux LXC distribution settings.
 */
export interface Lxc {
  /**
   * The Linux distribution name.
   */
  distribution: string;
  /**
   * The distribution release.
   */
  release: string;
}

export type MicroVmContainment = "microvm";

/**
 * MicroVM creation settings shared by create-and-run and provision requests.
 */
export interface MicroVmProvision {
  /**
   * Guest memory in MiB. Zero is rejected by semantic validation.
   */
  memoryMib?: number;
}

/**
 * A complete development provision request for the MicroVM backend.
 */
export interface MicroVmProvisionRequest {
  $schema?: string;
  _comment?: unknown;
  containment: MicroVmContainment;
  filesystem?: Filesystem;
  microvm: StateAwareMicroVm;
  network?: Network;
  phase: ProvisionPhase;
  runtimeConfig?: RuntimeConfig;
  telemetry?: Telemetry;
  version: Version;
}

/**
 * A durable WSLC volume, kept in the session store and mounted into the container.
 */
export interface NamedVolume {
  /**
   * Absolute mount path inside the container.
   */
  containerPath: string;
  /**
   * Volume name: at least two characters, a lowercase ASCII letter or digit first, then lowercase letters, digits, `_`, `.`, or `-`.
   */
  name: string;
  /**
   * Owner of the volume's root directory, applied only when the volume is created. Defaults to root.
   */
  owner?: NamedVolumeOwner;
  /**
   * Whether to mount the volume read-only. Defaults to `false`.
   */
  readOnly?: boolean;
}

/**
 * Owner applied to a WSLC named volume's root directory when it is created.
 */
export interface NamedVolumeOwner {
  /**
   * Linux group ID.
   */
  gid: number;
  /**
   * Linux user ID.
   */
  uid: number;
}

/**
 * Network access policy shared by the stable containment backends.
 */
export interface Network {
  /**
   * Optional outbound network rules.
   */
  egress?: NetworkEgress;
  /**
   * Optional inbound and host-loopback network rules.
   */
  ingress?: NetworkIngress;
}

export type NetworkAction = "allow" | "deny";

/**
 * Outbound network policy.
 */
export interface NetworkEgress {
  /**
   * Optional explicit allow rules.
   */
  allow?: NetworkRule[];
  /**
   * Optional action applied when no explicit rule matches.
   */
  default?: NetworkAction;
  /**
   * Optional explicit deny rules. Deny takes precedence over allow.
   */
  deny?: NetworkRule[];
}

/**
 * Inbound and host-loopback network policy.
 */
export interface NetworkIngress {
  /**
   * Optional default action for private-network inbound traffic. Denies when omitted.
   */
  default?: NetworkAction;
  /**
   * Optional bidirectional host-loopback connectivity action. Denies when omitted, independently of `default`.
   */
  hostLoopback?: NetworkAction;
}

/**
 * A CIDR destination, optionally excluding narrower ranges within it.
 */
export interface NetworkPeer {
  /**
   * The IPv4 or IPv6 CIDR this destination matches.
   */
  cidr: string;
  /**
   * Optional CIDRs excluded from this destination.
   */
  except?: string[];
}

/**
 * A protocol and destination-port selector.
 */
export interface NetworkPort {
  /**
   * Optional inclusive end of a destination-port range. Requires `port`.
   */
  endPort?: number;
  /**
   * Optional destination port. Omission matches every port.
   */
  port?: number;
  /**
   * Optional transport protocol. Defaults to `any`.
   */
  protocol?: NetworkProtocol;
}

export type NetworkProtocol = "tcp" | "udp" | "icmp" | "any";

/**
 * One outbound rule, matching destinations and ports.
 */
export interface NetworkRule {
  /**
   * Optional destination protocols and ports. Omission matches all.
   */
  ports?: NetworkPort[];
  /**
   * Optional destination CIDRs. Omission matches both IP families.
   */
  to?: NetworkPeer[];
}

export type NonEmptyString = string;

export type OneShotContainment = "process" | "processcontainer" | "lxc" | "bubblewrap" | "seatbelt" | "vm" | "windows_sandbox" | "microvm" | "hyperlight" | "wslc" | "isolation_session";

/**
 * One-shot Hyperlight backend settings.
 */
export interface OneShotHyperlight {
  /**
   * Guest runtime that `process.commandLine` is source for. Defaults to `agent`.
   */
  runtime?: HyperlightRuntime;
}

/**
 * Creation settings for the development MicroVM backend.
 */
export interface OneShotMicroVm {
  /**
   * Image reference including its registry, resolved by the signed NVX agent.
   */
  image: ImageReference;
  /**
   * Optional settings applied when creating the MicroVM.
   */
  provision?: MicroVmProvision;
}

/**
 * A complete one-shot `1.1.0-alpha` configuration request.
 */
export interface OneShotRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Optional externally assigned container identifier.
   */
  containerId?: string;
  /**
   * Optional containment selection.
   */
  containment?: OneShotContainment;
  /**
   * Legacy settings accepted for 1.x compatibility and ignored.
   */
  fallback?: Fallback;
  /**
   * Optional filesystem policy.
   */
  filesystem?: Filesystem;
  /**
   * Optional one-shot Hyperlight backend settings.
   */
  hyperlight?: OneShotHyperlight;
  /**
   * Optional lifecycle settings.
   */
  lifecycle?: Lifecycle;
  /**
   * Optional LXC distribution settings.
   */
  lxc?: Lxc;
  /**
   * Required image selection when containment is MicroVM.
   */
  microvm?: OneShotMicroVm;
  /**
   * Optional network policy.
   */
  network?: Network;
  /**
   * The process to execute.
   */
  process: Process;
  /**
   * Optional ProcessContainer settings.
   */
  processContainer?: ProcessContainer;
  /**
   * Optional runtime configuration settings.
   */
  runtimeConfig?: RuntimeConfig;
  /**
   * Optional macOS Seatbelt configuration.
   */
  seatbelt?: Seatbelt;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Optional placeholder development feature.
   */
  test?: TestFeature;
  /**
   * Optional cross-platform user-interface policy.
   */
  ui?: Ui;
  /**
   * The exact contract version marker.
   */
  version: Version;
  /**
   * Optional one-shot Windows Sandbox compatibility settings.
   */
  windowsSandbox?: OneShotWindowsSandbox;
  /**
   * Optional one-shot WSLC backend settings.
   */
  wslc?: OneShotWslc;
}

/**
 * Compatibility settings accepted for one-shot Windows Sandbox requests.
 */
export interface OneShotWindowsSandbox {
  /**
   * Optional daemon named-pipe override.
   */
  daemonPipeName?: string;
  /**
   * Legacy idle-timeout field retained for compatibility.
   */
  idleTimeout?: number;
  /**
   * Idle timeout before teardown, in milliseconds.
   */
  idleTimeoutMs?: number;
}

/**
 * One-shot WSLC backend settings.
 */
export interface OneShotWslc {
  /**
   * Requested virtual CPU count.
   */
  cpuCount?: number;
  /**
   * Whether GPU passthrough is enabled.
   */
  gpu?: boolean;
  /**
   * Container image reference.
   */
  image?: string;
  /**
   * Path to a local image tarball to import.
   */
  imageTarPath?: string;
  /**
   * Requested memory limit in megabytes.
   */
  memoryMb?: number;
  /**
   * Optional durable volumes, created in the store at `storagePath` on first use. Requires `storagePath`.
   */
  namedVolumes?: NamedVolume[];
  /**
   * Optional host-to-container TCP port mappings.
   */
  portMappings?: PortMapping[];
  /**
   * Optional storage path override.
   */
  storagePath?: string;
  /**
   * Target operating system inside the container.
   */
  targetOs?: string;
}

/**
 * A host-to-container WSLC port mapping.
 */
export interface PortMapping {
  /**
   * Non-zero TCP port inside the container.
   */
  containerPort: number;
  /**
   * Optional transport protocol. Only TCP is currently supported.
   */
  protocol?: TransportProtocol;
  /**
   * Non-zero TCP port on the Windows host.
   */
  windowsPort: number;
}

/**
 * Process execution settings.
 */
export interface Process {
  /**
   * The non-empty command line to execute.
   */
  commandLine: NonEmptyString;
  /**
   * Optional working directory.
   */
  cwd?: string;
  /**
   * Optional environment entries encoded as `KEY=VALUE` strings.
   *
   * Omitted gives the backend's default environment; supplied (including as an empty array) is used verbatim unless `inheritDefaultEnv` is set.
   */
  env?: string[];
  /**
   * Layer `env` on top of the backend's default environment rather than replacing it.
   */
  inheritDefaultEnv?: boolean;
  /**
   * Optional execution timeout in milliseconds.
   */
  timeout?: number;
}

/**
 * ProcessContainer-specific settings.
 */
export interface ProcessContainer {
  /**
   * Optional AppContainer capability names. Each entry must contain one name; commas are rejected because BaseContainer uses them as its wire delimiter. `learningModeLogging` and `permissiveLearningMode` are reserved; use `learningMode`, `--audit`, or `captureDenials` instead.
   */
  capabilities?: ProcessContainerCapability[];
  /**
   * Optional capture-denials policy.
   */
  captureDenials?: CaptureDenials;
  /**
   * Optional ProcessContainer-specific filesystem policy.
   */
  filesystem?: ProcessContainerFilesystem;
  /**
   * Optional learning-mode (deny-and-record)
   */
  learningMode?: boolean;
  /**
   * Whether least-privilege mode is enabled.
   */
  leastPrivilege?: boolean;
  /**
   * Optional ProcessContainer-specific network settings.
   */
  network?: ProcessContainerNetwork;
  /**
   * Optional service enumeration policy for native Windows ProcessContainer.
   */
  services?: ProcessContainerServices;
  /**
   * Optional ProcessContainer-specific user-interface policy.
   */
  ui?: ProcessContainerUi;
}

export type ProcessContainerCapability = string;

/**
 * ProcessContainer-specific filesystem policy.
 */
export interface ProcessContainerFilesystem {
  /**
   * Optional paths that may be queried or enumerated without granting file-content reads.
   */
  enumeratePaths?: string[];
}

/**
 * ProcessContainer-specific network settings.
 */
export interface ProcessContainerNetwork {
  /**
   * Optional loopback peer the contained process may reach in addition to the configured runtime proxy. Requires `runtimeConfig.networkProxy`.
   */
  allowedProxyPeer?: string;
}

/**
 * Native Windows ProcessContainer service enumeration policy.
 */
export interface ProcessContainerServices {
  /**
   * Allow enumeration of services visible to the sandbox. Only explicit true adds permission; omitted and false do not.
   */
  enumerateVisible?: boolean;
}

/**
 * ProcessContainer-specific user-interface policy.
 */
export interface ProcessContainerUi {
  /**
   * Whether desktop system control is allowed.
   */
  desktopSystemControl?: boolean;
  /**
   * Whether Input Method Editor access is allowed.
   */
  ime?: boolean;
  /**
   * Optional desktop-resource isolation level.
   */
  isolation?: ProcessContainerUiIsolation;
  /**
   * Optional system-settings access level.
   */
  systemSettings?: ProcessContainerUiSystemSettings;
}

export type ProcessContainerUiIsolation = "container" | "desktop" | "handles" | "atoms";

export type ProcessContainerUiSystemSettings = "none" | "parameters" | "display" | "all";

export type ProvisionPhase = "provision";

export type ProvisionSessionPhase = "provision-session";

/**
 * Runtime configuration supplied alongside the sandbox policy.
 */
export interface RuntimeConfig {
  /**
   * Optional HTTP/S proxy URL. Host-process backends require a localhost endpoint; WSLc requires an endpoint routable from its container and inherits the provisioned networking mode on exec.
   */
  networkProxy?: string;
}

/**
 * macOS Seatbelt backend settings.
 */
export interface Seatbelt {
  /**
   * Records sandbox denials to a JSON report.
   */
  captureDenials?: SeatbeltCaptureDenials;
  /**
   * IOKit user-client classes the process may open. When present, this replaces guiAccess's IOKit grant.
   */
  customIoKits?: SeatbeltCustomRules;
  /**
   * Mach service global names the process may resolve. When present, this replaces guiAccess's Mach lookup grant.
   */
  customMachLookups?: SeatbeltCustomRules;
  /**
   * Mach service names the process may register. Each present scope (`global` or `local`) replaces guiAccess's registration grant for it.
   */
  customMachRegisters?: SeatbeltCustomMachRegisters;
  /**
   * POSIX shared memory names the process may use. When present, this replaces guiAccess's shared memory grant.
   */
  customPosixShm?: SeatbeltCustomPosixShm;
  /**
   * Additional Mach service global names the process may resolve. Deprecated: use `customMachLookups.allow`.
   */
  extraMachLookups?: string[];
  /**
   * Allows all Mach lookups and registrations, IOKit user clients, and POSIX shared memory, plus writes to the system temp folders. This includes system services that can make network requests for the sandbox. Deprecated: use the `custom*` Mach, IOKit, and shared memory lists.
   */
  guiAccess?: boolean;
  /**
   * Whether macOS Keychain access is allowed.
   */
  keychainAccess?: boolean;
  /**
   * Whether the contained process may allocate nested pseudo-terminals.
   */
  nestedPty?: boolean;
  /**
   * Optional override of the generated sandbox profile.
   */
  profileOverride?: string;
}

/**
 * macOS Seatbelt denial-capture settings.
 */
export interface SeatbeltCaptureDenials {
  /**
   * How each ungranted access is handled while it is recorded.
   */
  mode?: CaptureDenialsMode;
  /**
   * Optional absolute file path for the denial report; may start with `~/`.
   */
  outputPath?: string;
  /**
   * Whether to keep the run's raw `log stream` lines as `.seatbelt.log` next to the report. The trace can contain sensitive paths; callers are responsible for deleting it.
   */
  retainEtl?: boolean;
}

export type SeatbeltCustomDefault = "allow" | "deny";

/**
 * Mach service registration rules, by name scope.
 */
export interface SeatbeltCustomMachRegisters {
  /**
   * Names registered with launchd, visible to other processes.
   */
  global?: SeatbeltCustomRules;
  /**
   * Per-process names, shown as `(per-pid)` in denial reports.
   */
  local?: SeatbeltCustomRules;
}

/**
 * POSIX shared memory rules, by access. An entry ending in `*` matches every name with that prefix. Each listed name gets exactly its list's access; a longer entry wins over a shorter prefix. `deny` entries win over every other list.
 */
export interface SeatbeltCustomPosixShm {
  /**
   * Names the process may read, write, and create.
   */
  create?: string[];
  /**
   * Access for unlisted names. Defaults to `deny`.
   */
  default?: SeatbeltPosixShmAccess;
  /**
   * Names to deny.
   */
  deny?: string[];
  /**
   * Names the process may read, write, create, and delete.
   */
  own?: string[];
  /**
   * Names the process may only read.
   */
  read?: string[];
  /**
   * Existing names the process may read and write.
   */
  readWrite?: string[];
}

/**
 * Allow and deny lists for one kind of Seatbelt name. An entry ending in `*` matches every name with that prefix. `deny` entries win over `allow`.
 */
export interface SeatbeltCustomRules {
  /**
   * Names to allow.
   */
  allow?: string[];
  /**
   * Access for unlisted names. Defaults to `deny`.
   */
  default?: SeatbeltCustomDefault;
  /**
   * Names to deny, including names MXC allows by default.
   */
  deny?: string[];
}

export type SeatbeltPosixShmAccess = "deny" | "read" | "readWrite" | "create" | "own";

export type StartPhase = "start";

/**
 * A complete state-aware `start` request.
 */
export interface StartRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Exact `start` phase marker.
   */
  phase: StartPhase;
  /**
   * Identifier returned by the provision phase.
   */
  sandboxId: string;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
}

/**
 * State-aware IsolationSession settings.
 */
export interface StateAwareIsolationSession {
  /**
   * Optional provision-phase settings.
   */
  provision?: IsolationSessionProvision;
}

/**
 * State-aware MicroVM settings.
 */
export interface StateAwareMicroVm {
  /**
   * Image reference including its registry, fixed for this container's lifetime.
   */
  image: ImageReference;
  /**
   * Optional provision-phase settings.
   */
  provision?: MicroVmProvision;
}

/**
 * A closed W365 settings object containing only checkout settings.
 */
export interface StateAwareW365AgentsProvision {
  /**
   * Optional provision settings; an empty wrapper remains distinct from omission.
   */
  provision?: W365AgentsProvision;
}

/**
 * State-aware WSLC settings.
 */
export interface StateAwareWslc {
  /**
   * Optional provision-phase settings.
   */
  provision?: WslcProvision;
}

/**
 * WSLc settings for provisioning a shared utility VM.
 */
export interface StateAwareWslcSession {
  provisionSession?: WslcProvisionSession;
}

export type StopPhase = "stop";

/**
 * A complete state-aware `stop` request.
 */
export interface StopRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Exact `stop` phase marker.
   */
  phase: StopPhase;
  /**
   * Identifier returned by the provision phase.
   */
  sandboxId: string;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
}

/**
 * Telemetry settings.
 */
export interface Telemetry {
  /**
   * Whether telemetry is enabled.
   */
  enabled?: boolean;
}

/**
 * Placeholder development feature used to exercise feature plumbing.
 */
export interface TestFeature {
  /**
   * The message for the test feature.
   */
  message?: string;
}

export type TransportProtocol = "tcp";

/**
 * Cross-platform user-interface policy.
 */
export interface Ui {
  /**
   * Optional clipboard access level.
   */
  clipboard?: UiClipboard;
  /**
   * Whether visible user interface is disabled.
   */
  disable?: boolean;
  /**
   * Whether keyboard and mouse input injection is allowed.
   */
  injection?: boolean;
}

export type UiClipboard = "none" | "read" | "write" | "all";

export type Version = "1.1.0-alpha";

export type W365AgentsContainment = "w365_agents";

export type W365AgentsGuid = string;

/**
 * W365 checkout settings. Defaults and resolved service validation belong to the backend.
 */
export interface W365AgentsProvision {
  /**
   * Optional pool identifier; omission lets the backend try assigned pools.
   */
  poolId?: W365AgentsGuid;
  /**
   * Optional user object identifier.
   */
  userObjectId?: W365AgentsGuid;
  /**
   * Optional user type.
   */
  userType?: W365AgentsUserType;
}

/**
 * The complete development W365 provision request, excluding unenforceable local policy.
 */
export interface W365AgentsProvisionRequest {
  /**
   * Optional editor schema reference.
   */
  $schema?: string;
  /**
   * Optional annotation.
   */
  _comment?: unknown;
  /**
   * W365 containment marker.
   */
  containment: W365AgentsContainment;
  /**
   * Provision phase marker.
   */
  phase: ProvisionPhase;
  /**
   * Optional telemetry settings.
   */
  telemetry?: Telemetry;
  /**
   * Development contract version.
   */
  version: Version;
  /**
   * Optional provision settings; missing configuration is not defaulted by parsing.
   */
  w365Agents?: StateAwareW365AgentsProvision;
}

export type W365AgentsUserType = "Local" | "HumanUser" | "Agentic";

export type WindowsSandboxContainment = "windows_sandbox";

/**
 * A complete state-aware `provision` request for windows_sandbox
 */
export interface WindowsSandboxProvisionRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Exact `windows_sandbox` containment marker.
   */
  containment: WindowsSandboxContainment;
  /**
   * Optional filesystem policy.
   */
  filesystem?: Filesystem;
  /**
   * Exact `provision` phase marker.
   */
  phase: ProvisionPhase;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
}

export type WslcContainment = "wslc";

/**
 * Request to release an empty WSLc session.
 */
export interface WslcDeprovisionSessionRequest {
  /**
   * JSON Schema URL for editor validation.
   */
  $schema?: string;
  /**
   * Annotation ignored by the runtime.
   */
  _comment?: unknown;
  containment: WslcContainment;
  phase: DeprovisionSessionPhase;
  /**
   * Session identifier returned by provision-session.
   */
  sessionId: string;
  telemetry?: Telemetry;
  version: Version;
}

/**
 * WSLC settings accepted during provisioning.
 */
export interface WslcProvision {
  /**
   * Optional container image reference.
   */
  image?: string;
  /**
   * Optional path to a local container image archive.
   */
  imageTarPath?: string;
  /**
   * Optional host-to-container TCP port mappings.
   */
  portMappings?: PortMapping[];
  /**
   * Session to join; omitted to use the shared default VM.
   */
  sessionId?: string;
}

/**
 * A complete state-aware `provision` request for wslc
 */
export interface WslcProvisionRequest {
  /**
   * Optional JSON Schema reference for editor validation.
   */
  $schema?: string;
  /**
   * Optional human-readable annotation ignored by the runtime.
   */
  _comment?: unknown;
  /**
   * Exact `wslc` containment marker.
   */
  containment: WslcContainment;
  /**
   * Optional filesystem policy fixed at provision time.
   */
  filesystem?: Filesystem;
  /**
   * Optional network policy fixed at provision time.
   */
  network?: Network;
  /**
   * Exact `provision` phase marker.
   */
  phase: ProvisionPhase;
  /**
   * Optional runtime settings fixed at provision time.
   */
  runtimeConfig?: RuntimeConfig;
  /**
   * Optional telemetry configuration.
   */
  telemetry?: Telemetry;
  /**
   * Exact development contract version.
   */
  version: Version;
  /**
   * Optional WSLC provision settings.
   */
  wslc?: StateAwareWslc;
}

/**
 * Utility VM sizing shared by every sandbox in the session.
 */
export interface WslcProvisionSession {
  /**
   * Virtual CPUs available to the session's utility VM.
   */
  cpuCount?: number;
  /**
   * Enable GPU passthrough for the session's utility VM.
   */
  gpu?: boolean;
  /**
   * Utility VM memory ceiling, in megabytes.
   */
  memoryMb?: number;
}

/**
 * Request to create a WSLc session.
 */
export interface WslcProvisionSessionRequest {
  /**
   * JSON Schema URL for editor validation.
   */
  $schema?: string;
  /**
   * Annotation ignored by the runtime.
   */
  _comment?: unknown;
  containment: WslcContainment;
  phase: ProvisionSessionPhase;
  telemetry?: Telemetry;
  version: Version;
  wslc?: StateAwareWslcSession;
}

/**
 * Exact mutable MXC development configuration contract.
 */
export type MXCConfiguration = OneShotRequest | WslcDeprovisionSessionRequest | DeprovisionRequest | StopRequest | ExecRequest | StartRequest | W365AgentsProvisionRequest | WslcProvisionRequest | MicroVmProvisionRequest | IsolationSessionProvisionRequest | WindowsSandboxProvisionRequest | WslcProvisionSessionRequest;
