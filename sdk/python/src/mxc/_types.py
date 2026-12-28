"""Typed V1 authoring inputs, exported through mxc.v1."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

NetworkAction = Literal["allow", "deny"]
NetworkProtocol = Literal["tcp", "udp", "icmp", "any"]
ClipboardPolicy = Literal["none", "read", "write", "all"]


@dataclass(frozen=True, kw_only=True)
class FilesystemPolicy:
    readwrite_paths: Sequence[str] | None = None
    readonly_paths: Sequence[str] | None = None
    denied_paths: Sequence[str] | None = None
    clear_policy_on_exit: bool | None = None


@dataclass(frozen=True, kw_only=True)
class NetworkPeer:
    cidr: str
    except_cidrs: Sequence[str] | None = field(default=None, metadata={"json": "except"})


@dataclass(frozen=True, kw_only=True)
class NetworkPort:
    protocol: NetworkProtocol | None = None
    port: int | None = None
    end_port: int | None = None


@dataclass(frozen=True, kw_only=True)
class NetworkRule:
    to: Sequence[NetworkPeer] | None = None
    ports: Sequence[NetworkPort] | None = None


@dataclass(frozen=True, kw_only=True)
class NetworkEgress:
    default: NetworkAction | None = None
    allow: Sequence[NetworkRule] | None = None
    deny: Sequence[NetworkRule] | None = None


@dataclass(frozen=True, kw_only=True)
class NetworkIngress:
    default: NetworkAction | None = None
    host_loopback: NetworkAction | None = None


@dataclass(frozen=True, kw_only=True)
class NetworkRuntimeConfig:
    network_proxy: str | None = None


@dataclass(frozen=True, kw_only=True)
class NetworkPolicy:
    egress: NetworkEgress | None = None
    ingress: NetworkIngress | None = None
    runtime_config: NetworkRuntimeConfig | None = None


@dataclass(frozen=True, kw_only=True)
class UiPolicy:
    disable: bool
    clipboard: ClipboardPolicy | None = None
    allow_input_injection: bool | None = None


@dataclass(frozen=True, kw_only=True)
class BaseProcessUiConfig:
    isolation: Literal["desktop", "handles", "atoms", "container"]
    desktop_system_control: bool
    system_settings: str
    ime: bool


@dataclass(frozen=True, kw_only=True)
class CaptureDenialsConfig:
    mode: Literal["block", "allow"] | None = None
    output_path: str | None = None
    retain_etl: bool | None = None


@dataclass(frozen=True, kw_only=True)
class ProcessContainerFilesystem:
    enumerate_paths: Sequence[str] | None = None


@dataclass(frozen=True, kw_only=True)
class ProcessContainerNetwork:
    allowed_proxy_peer: str | None = None


@dataclass(frozen=True, kw_only=True)
class ProcessContainerConfig:
    learning_mode: bool | None = None
    capabilities: Sequence[str] | None = None
    capture_denials: CaptureDenialsConfig | None = None
    ui: BaseProcessUiConfig | None = None
    filesystem: ProcessContainerFilesystem | None = None
    network: ProcessContainerNetwork | None = None


@dataclass(frozen=True, kw_only=True)
class LxcConfig:
    distribution: str | None = None
    release: str | None = None


@dataclass(frozen=True, kw_only=True)
class SeatbeltConfig:
    profile_override: str | None = None
    gui_access: bool | None = None
    nested_pty: bool | None = None
    keychain_access: bool | None = None
    extra_mach_lookups: Sequence[str] | None = None


@dataclass(frozen=True, kw_only=True)
class PortMapping:
    windows_port: int
    container_port: int
    protocol: Literal["tcp"] | None = None


@dataclass(frozen=True, kw_only=True)
class WslcConfig:
    image: str | None = None
    storage_path: str | None = None
    target_os: Literal["linux"] | None = None
    cpu_count: int | None = None
    memory_mb: int | None = None
    gpu: bool | None = None
    image_tar_path: str | None = None
    port_mappings: Sequence[PortMapping] | None = None


@dataclass(frozen=True, kw_only=True)
class Process:
    pass


@dataclass(frozen=True, kw_only=True)
class ProcessContainer:
    config: ProcessContainerConfig | None = None


@dataclass(frozen=True, kw_only=True)
class Bubblewrap:
    pass


@dataclass(frozen=True, kw_only=True)
class Lxc:
    config: LxcConfig | None = None


@dataclass(frozen=True, kw_only=True)
class Seatbelt:
    config: SeatbeltConfig | None = None


@dataclass(frozen=True, kw_only=True)
class Wslc:
    config: WslcConfig | None = None


@dataclass(frozen=True, kw_only=True)
class IsolationSession:
    pass


Containment = Process | ProcessContainer | Bubblewrap | Lxc | Seatbelt | Wslc | IsolationSession


@dataclass(frozen=True, kw_only=True)
class ContainerRequest:
    command: str
    containment: Containment = field(default_factory=Process)
    filesystem: FilesystemPolicy | None = None
    network: NetworkPolicy | None = None
    ui: UiPolicy | None = None
    timeout_ms: int | None = None
    container_name: str | None = None
    working_directory: str | None = None
    environment: Mapping[str, str] | None = None
    inherit_default_environment: bool | None = None


@dataclass(frozen=True, kw_only=True)
class TelemetryConfig:
    enabled: bool | None = None


@dataclass(frozen=True, kw_only=True)
class RunOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class SpawnOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class SpawnExtendedOptions:
    telemetry: TelemetryConfig | None = None
    stdio: Literal["pipes", "inherit", "merged_pipes"] = "pipes"


@dataclass(frozen=True)
class CaptureDenialsResult:
    output_path: str
    exit_code: int
    total_denials: int
    denied_resources_truncated: bool
    etl_path: str | None = None


@dataclass(frozen=True)
class CaptureDenialsError:
    message: str
    etl_path: str


@dataclass(frozen=True)
class ExecutionMetadata:
    capture_denials: CaptureDenialsResult | None = None
    capture_denials_error: CaptureDenialsError | None = None


@dataclass(frozen=True)
class WaitResult:
    exit_code: int
    timed_out: bool


@dataclass(frozen=True)
class ExecutionResult:
    stdout: str
    stderr: str
    exit_code: int
    timed_out: bool
    warnings: tuple[str, ...] = ()
    output_metadata: ExecutionMetadata | None = None
