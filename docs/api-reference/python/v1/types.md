# Python V1 types

> **Audience:** MXC consumers

Public entrypoint: `mxc.v1`. [Operations](api.md) | [Overview](README.md)

Optional `None` values are omitted; empty collections and false/zero values
remain explicit. Policy inputs use keyword-only frozen dataclasses.
Container IDs are opaque and persistent-container ownership is explicit.

```python
ClipboardPolicy = Literal['none', 'read', 'write', 'all']
Containment = Process | ProcessContainer | Bubblewrap | Lxc | Seatbelt | Wslc | IsolationSession
NetworkAction = Literal['allow', 'deny']
NetworkProtocol = Literal['tcp', 'udp', 'icmp', 'any']
ProvisionRequest = IsolationSessionProvisionRequest | WslcProvisionRequest
TelemetryConsentDecision = Literal['yes', 'no', 'dismissed']
TelemetryConsentPresenter = Callable[[TelemetryConsentPrompt], TelemetryConsentDecision]
TelemetryConsentResult = Literal['granted', 'denied', 'dismissed', 'withdrawn', 'alreadyGranted', 'policyBlocked', 'presentationUnavailable', 'notApplicable']
TelemetryConsentState = Literal['granted', 'denied', 'undetermined', 'not-applicable']
TelemetryPolicyState = Literal['unrestricted', 'allowed', 'blocked', 'not-applicable']
```

## `AvailableBackend`

```python
@dataclass(frozen=True)
class AvailableBackend:
    backend: str
    tier: str | None
    capabilities: tuple[str, ...]
    warnings: tuple[str, ...]
```

## `BaseProcessUiConfig`

```python
@dataclass(frozen=True, kw_only=True)
class BaseProcessUiConfig:
    isolation: Literal['desktop', 'handles', 'atoms', 'container']
    desktop_system_control: bool
    system_settings: str
    ime: bool
```

## `Bubblewrap`

```python
@dataclass(frozen=True, kw_only=True)
class Bubblewrap:
    ...
```

## `BubblewrapNetworkSupport`

```python
@dataclass(frozen=True)
class BubblewrapNetworkSupport:
    proxy_enforcement: Literal['supported', 'unsupported']
    warnings: tuple[str, ...]
```

## `CaptureDenialsConfig`

```python
@dataclass(frozen=True, kw_only=True)
class CaptureDenialsConfig:
    mode: Literal['block', 'allow'] | None = None
    output_path: str | None = None
    retain_etl: bool | None = None
```

## `CaptureDenialsError`

```python
@dataclass(frozen=True)
class CaptureDenialsError:
    message: str
    etl_path: str
```

## `CaptureDenialsResult`

```python
@dataclass(frozen=True)
class CaptureDenialsResult:
    output_path: str
    exit_code: int
    total_denials: int
    denied_resources_truncated: bool
    etl_path: str | None = None
```

## `ContainerId`

```python
@dataclass(frozen=True)
class ContainerId:
    value: str

    @property
    def backend(self) -> str:
        ...
```

## `ContainerRequest`

```python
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
```

## `DeprovisionOptions`

```python
@dataclass(frozen=True, kw_only=True)
class DeprovisionOptions:
    telemetry: TelemetryConfig | None = None
```

## `DirectionalNetworkPolicy`

```python
@dataclass(frozen=True, kw_only=True)
class DirectionalNetworkPolicy:
    egress: NetworkEgress | None = None
    ingress: NetworkIngress | None = None
```

## `ErrorCode`

```python
class ErrorCode(StrEnum):
    MALFORMED_REQUEST = 'malformed_request'
    UNSUPPORTED_CONTAINMENT = 'unsupported_containment'
    UNSUPPORTED_PHASE = 'unsupported_phase'
    BACKEND_UNAVAILABLE = 'backend_unavailable'
    MALFORMED_ID = 'malformed_id'
    STALE_ID = 'stale_id'
    NOT_PROVISIONED = 'not_provisioned'
    NOT_STARTED = 'not_started'
    ALREADY_STARTED = 'already_started'
    ALREADY_STOPPED = 'already_stopped'
    POLICY_VALIDATION = 'policy_validation'
    BACKEND_ERROR = 'backend_error'
```

## `ExecutionMetadata`

```python
@dataclass(frozen=True)
class ExecutionMetadata:
    capture_denials: CaptureDenialsResult | None = None
    capture_denials_error: CaptureDenialsError | None = None
```

## `ExecutionRequest`

```python
@dataclass(frozen=True, kw_only=True)
class ExecutionRequest:
    command: str
    working_directory: str | None = None
    environment: Mapping[str, str] | None = None
    inherit_default_environment: bool | None = None
    timeout_ms: int | None = None
    network: ProcessNetworkConfig | None = None
```

## `ExecutionResult`

```python
@dataclass(frozen=True)
class ExecutionResult:
    stdout: str
    stderr: str
    exit_code: int
    timed_out: bool
    warnings: tuple[str, ...] = ()
    output_metadata: ExecutionMetadata | None = None
```

## `FilesystemPolicy`

```python
@dataclass(frozen=True, kw_only=True)
class FilesystemPolicy:
    readwrite_paths: Sequence[str] | None = None
    readonly_paths: Sequence[str] | None = None
    denied_paths: Sequence[str] | None = None
    clear_policy_on_exit: bool | None = None
```

## `IsolationSession`

```python
@dataclass(frozen=True, kw_only=True)
class IsolationSession:
    ...
```

## `IsolationSessionEgress`

```python
@dataclass(frozen=True, kw_only=True)
class IsolationSessionEgress:
    default: Literal['allow'] = 'allow'
```

## `IsolationSessionIngress`

```python
@dataclass(frozen=True, kw_only=True)
class IsolationSessionIngress:
    default: Literal['allow'] = 'allow'
    host_loopback: Literal['allow'] = 'allow'
```

## `IsolationSessionNetwork`

```python
@dataclass(frozen=True, kw_only=True)
class IsolationSessionNetwork:
    egress: IsolationSessionEgress = field(default_factory=IsolationSessionEgress)
    ingress: IsolationSessionIngress = field(default_factory=IsolationSessionIngress)
```

## `IsolationSessionProvisionMetadata`

```python
@dataclass(frozen=True)
class IsolationSessionProvisionMetadata:
    agent_user_name: str
    agent_user_sid: str
    ephemeral_workspace_path: str
```

## `IsolationSessionProvisionRequest`

```python
@dataclass(frozen=True, kw_only=True)
class IsolationSessionProvisionRequest:
    network: IsolationSessionNetwork
    app_id: str | None = None
```

## `LifecycleResult`

```python
@dataclass(frozen=True)
class LifecycleResult:
    warnings: tuple[str, ...] = ()
```

## `Lxc`

```python
@dataclass(frozen=True, kw_only=True)
class Lxc:
    config: LxcConfig | None = None
```

## `LxcConfig`

```python
@dataclass(frozen=True, kw_only=True)
class LxcConfig:
    distribution: str | None = None
    release: str | None = None
```

## `MxcCleanupError`

```python
class MxcCleanupError(MxcError):

    def __init__(self, recovery_result: object) -> None:
        ...
```

## `MxcError`

```python
class MxcError(Exception):

    def __init__(self, code: ErrorCode, message: str, *, operation: str | None=None, native_code: str | None=None, remediation: str | None=None, details: object=None, ffi_status: int | None=None) -> None:
        ...
```

## `MxcProcess`

```python
class MxcProcess:

    @property
    def id(self) -> int:
        ...

    @property
    def standard_input(self) -> WriteStream | None:
        ...

    @property
    def standard_output(self) -> ReadStream | None:
        ...

    @property
    def standard_error(self) -> ReadStream | None:
        ...

    @property
    def warnings(self) -> tuple[str, ...]:
        ...

    @property
    def output_metadata(self) -> ExecutionMetadata | None:
        ...

    def try_wait(self) -> WaitResult | None:
        ...

    def wait(self) -> WaitResult:
        ...

    def kill(self) -> None:
        ...

    def close(self) -> None:
        ...

    def __enter__(self) -> Self:
        ...

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None) -> None:
        ...
```

## `MxcPtyProcess`

```python
class MxcPtyProcess(MxcProcess):

    def resize(self, rows: int, columns: int) -> None:
        ...
```

## `NetworkEgress`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkEgress:
    default: NetworkAction | None = None
    allow: Sequence[NetworkRule] | None = None
    deny: Sequence[NetworkRule] | None = None
```

## `NetworkIngress`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkIngress:
    default: NetworkAction | None = None
    host_loopback: NetworkAction | None = None
```

## `NetworkPeer`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkPeer:
    cidr: str
    except_cidrs: Sequence[str] | None = field(default=None, metadata={'json': 'except'})
```

## `NetworkPolicy`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkPolicy:
    egress: NetworkEgress | None = None
    ingress: NetworkIngress | None = None
    runtime_config: NetworkRuntimeConfig | None = None
```

## `NetworkPort`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkPort:
    protocol: NetworkProtocol | None = None
    port: int | None = None
    end_port: int | None = None
```

## `NetworkRule`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkRule:
    to: Sequence[NetworkPeer] | None = None
    ports: Sequence[NetworkPort] | None = None
```

## `NetworkRuntimeConfig`

```python
@dataclass(frozen=True, kw_only=True)
class NetworkRuntimeConfig:
    network_proxy: str | None = None
```

## `PlatformSupport`

```python
@dataclass(frozen=True)
class PlatformSupport:
    is_supported: bool
    reason: str | None
    available_methods: tuple[str, ...]
    bubblewrap_network: 'BubblewrapNetworkSupport | None' = None
```

## `PortMapping`

```python
@dataclass(frozen=True, kw_only=True)
class PortMapping:
    windows_port: int
    container_port: int
    protocol: Literal['tcp'] | None = None
```

## `ProbeFacts`

```python
@dataclass(frozen=True)
class ProbeFacts:
    base_container_api_present: bool
    native_capture_available: bool
    guarded_capture_available: bool
    bfscfg_present: bool
    bfs_compiled_in: bool
    base_container_supports_deny_paths: bool
    base_container_supports_enumerate_paths: bool
    base_container_supports_ingress_host_loopback_allow: bool
    base_container_supports_identityless_loopback_proxy: bool
    isolation_session_available: bool
    hyperlight_available: bool
    ui_capabilities: UiCapabilitySupport
```

## `ProbeOutput`

```python
@dataclass(frozen=True)
class ProbeOutput:
    warnings: tuple[str, ...]
    probes: ProbeFacts
    tier: str | None = None
    needs_dacl_augmentation: bool | None = None
    error: str | None = None
```

## `Process`

```python
@dataclass(frozen=True, kw_only=True)
class Process:
    ...
```

## `ProcessContainer`

```python
@dataclass(frozen=True, kw_only=True)
class ProcessContainer:
    config: ProcessContainerConfig | None = None
```

## `ProcessContainerConfig`

```python
@dataclass(frozen=True, kw_only=True)
class ProcessContainerConfig:
    learning_mode: bool | None = None
    capabilities: Sequence[str] | None = None
    capture_denials: CaptureDenialsConfig | None = None
    ui: BaseProcessUiConfig | None = None
    filesystem: ProcessContainerFilesystem | None = None
    network: ProcessContainerNetwork | None = None
```

## `ProcessContainerFilesystem`

```python
@dataclass(frozen=True, kw_only=True)
class ProcessContainerFilesystem:
    enumerate_paths: Sequence[str] | None = None
```

## `ProcessContainerNetwork`

```python
@dataclass(frozen=True, kw_only=True)
class ProcessContainerNetwork:
    allowed_proxy_peer: str | None = None
```

## `ProcessNetworkConfig`

```python
@dataclass(frozen=True, kw_only=True)
class ProcessNetworkConfig:
    runtime_config: NetworkRuntimeConfig | None = None
```

## `ProvisionOptions`

```python
@dataclass(frozen=True, kw_only=True)
class ProvisionOptions:
    telemetry: TelemetryConfig | None = None
```

## `ProvisionResult`

```python
@dataclass(frozen=True)
class ProvisionResult:
    container_id: ContainerId
    metadata: IsolationSessionProvisionMetadata | None = None
    warnings: tuple[str, ...] = ()
```

## `PtySize`

```python
@dataclass(frozen=True, kw_only=True)
class PtySize:
    rows: int = 24
    columns: int = 80
```

## `ReadStream`

```python
class ReadStream(io.RawIOBase):

    def readable(self) -> bool:
        ...

    def read(self, size: int=-1) -> bytes:
        ...

    def readinto(self, buffer: Any) -> int:
        ...

    def close(self) -> None:
        ...
```

## `RunInContainerOptions`

```python
@dataclass(frozen=True, kw_only=True)
class RunInContainerOptions:
    telemetry: TelemetryConfig | None = None
```

## `RunOptions`

```python
@dataclass(frozen=True, kw_only=True)
class RunOptions:
    telemetry: TelemetryConfig | None = None
```

## `Seatbelt`

```python
@dataclass(frozen=True, kw_only=True)
class Seatbelt:
    config: SeatbeltConfig | None = None
```

## `SeatbeltConfig`

```python
@dataclass(frozen=True, kw_only=True)
class SeatbeltConfig:
    profile_override: str | None = None
    gui_access: bool | None = None
    nested_pty: bool | None = None
    keychain_access: bool | None = None
    extra_mach_lookups: Sequence[str] | None = None
```

## `SpawnExtendedOptions`

```python
@dataclass(frozen=True, kw_only=True)
class SpawnExtendedOptions:
    telemetry: TelemetryConfig | None = None
    stdio: Literal['pipes', 'inherit', 'merged_pipes'] = 'pipes'
```

## `SpawnInContainerOptions`

```python
@dataclass(frozen=True, kw_only=True)
class SpawnInContainerOptions:
    telemetry: TelemetryConfig | None = None
```

## `SpawnInContainerWithPtyOptions`

```python
@dataclass(frozen=True, kw_only=True)
class SpawnInContainerWithPtyOptions:
    telemetry: TelemetryConfig | None = None
    size: PtySize = field(default_factory=PtySize)
```

## `SpawnOptions`

```python
@dataclass(frozen=True, kw_only=True)
class SpawnOptions:
    telemetry: TelemetryConfig | None = None
```

## `SpawnWithPtyOptions`

```python
@dataclass(frozen=True, kw_only=True)
class SpawnWithPtyOptions:
    telemetry: TelemetryConfig | None = None
    size: PtySize = field(default_factory=PtySize)
```

## `StartOptions`

```python
@dataclass(frozen=True, kw_only=True)
class StartOptions:
    telemetry: TelemetryConfig | None = None
```

## `StopOptions`

```python
@dataclass(frozen=True, kw_only=True)
class StopOptions:
    telemetry: TelemetryConfig | None = None
```

## `TelemetryConfig`

```python
@dataclass(frozen=True, kw_only=True)
class TelemetryConfig:
    enabled: bool | None = None
```

## `TelemetryConsentMessage`

```python
@dataclass(frozen=True)
class TelemetryConsentMessage:
    id: str
    text: str
```

## `TelemetryConsentOutcome`

```python
@dataclass(frozen=True)
class TelemetryConsentOutcome:
    action: Literal['request', 'withdraw']
    result: TelemetryConsentResult
    stored_state: TelemetryConsentState
    effective_state: TelemetryConsentState
    policy: TelemetryPolicyState
    needs_prompt: bool
```

## `TelemetryConsentPrompt`

```python
@dataclass(frozen=True)
class TelemetryConsentPrompt:
    resource_version: int
    locale: str
    title: TelemetryConsentMessage
    body: TelemetryConsentMessage
    affirmative_label: TelemetryConsentMessage
    negative_label: TelemetryConsentMessage
    learn_more_label: TelemetryConsentMessage
    learn_more_url: str
```

## `TelemetryConsentStatus`

```python
@dataclass(frozen=True)
class TelemetryConsentStatus:
    state: TelemetryConsentState
    stored_state: TelemetryConsentState
    effective_state: TelemetryConsentState
    policy: TelemetryPolicyState
    needs_prompt: bool
    error: str | None = None
```

## `UiCapabilitySupport`

```python
@dataclass(frozen=True)
class UiCapabilitySupport:
    can_block_clipboard_read: bool
    can_block_clipboard_write: bool
    can_block_input_injection: bool
    can_block_input_method_changes: bool
    can_block_external_ui_objects: bool
    can_block_global_ui_namespace: bool
    can_block_desktop_switching: bool
    can_block_logoff_or_shutdown: bool
    can_block_system_parameter_changes: bool
    can_block_display_settings_changes: bool
```

## `UiPolicy`

```python
@dataclass(frozen=True, kw_only=True)
class UiPolicy:
    disable: bool
    clipboard: ClipboardPolicy | None = None
    allow_input_injection: bool | None = None
```

## `ValidationResult`

```python
@dataclass(frozen=True)
class ValidationResult:
    warnings: tuple[str, ...] = ()
```

## `WaitResult`

```python
@dataclass(frozen=True)
class WaitResult:
    exit_code: int
    timed_out: bool
```

## `WriteStream`

```python
class WriteStream(io.RawIOBase):

    def writable(self) -> bool:
        ...

    def write(self, data: Any) -> int:
        ...

    def flush(self) -> None:
        ...

    def close(self) -> None:
        ...
```

## `Wslc`

```python
@dataclass(frozen=True, kw_only=True)
class Wslc:
    config: WslcConfig | None = None
```

## `WslcConfig`

```python
@dataclass(frozen=True, kw_only=True)
class WslcConfig:
    image: str | None = None
    storage_path: str | None = None
    target_os: Literal['linux'] | None = None
    cpu_count: int | None = None
    memory_mb: int | None = None
    gpu: bool | None = None
    image_tar_path: str | None = None
    port_mappings: Sequence[PortMapping] | None = None
```

## `WslcProvisionRequest`

```python
@dataclass(frozen=True, kw_only=True)
class WslcProvisionRequest:
    filesystem: FilesystemPolicy | None = None
    network: DirectionalNetworkPolicy | None = None
    image: str | None = None
    image_tar_path: str | None = None
```

## `FilesystemPolicyResult`

```python
@dataclass(frozen=True)
class FilesystemPolicyResult:
    readonly_paths: tuple[str, ...] = ()
    readwrite_paths: tuple[str, ...] = ()
```

## `ToolsPolicyOptions`

```python
@dataclass(frozen=True, kw_only=True)
class ToolsPolicyOptions:
    container_type: Literal['processcontainer'] | None = None
```

## `AsyncMxcProcess`

```python
class AsyncMxcProcess:

    @property
    def standard_input(self) -> AsyncWriteStream | None:
        ...

    @property
    def standard_output(self) -> AsyncReadStream | None:
        ...

    @property
    def standard_error(self) -> AsyncReadStream | None:
        ...

    async def get_warnings(self) -> tuple[str, ...]:
        ...

    async def get_output_metadata(self) -> ExecutionMetadata | None:
        ...

    async def try_wait(self) -> WaitResult | None:
        ...

    async def wait(self) -> WaitResult:
        ...

    async def kill(self) -> None:
        ...

    async def close(self) -> None:
        ...

    async def __aenter__(self) -> Self:
        ...

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None) -> None:
        ...
```

## `AsyncMxcPtyProcess`

```python
class AsyncMxcPtyProcess(AsyncMxcProcess):

    async def resize(self, rows: int, columns: int) -> None:
        ...
```

## `AsyncReadStream`

```python
class AsyncReadStream:

    async def read(self, size: int=-1) -> bytes:
        ...

    async def close(self) -> None:
        ...

    async def __aenter__(self) -> Self:
        ...

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None) -> None:
        ...
```

## `AsyncWriteStream`

```python
class AsyncWriteStream:

    async def write(self, data: bytes) -> int:
        ...

    async def flush(self) -> None:
        ...

    async def close(self) -> None:
        ...

    async def __aenter__(self) -> Self:
        ...

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None) -> None:
        ...
```
