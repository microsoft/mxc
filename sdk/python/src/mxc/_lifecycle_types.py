from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

from ._errors import ErrorCode, MxcError
from ._types import (
    FilesystemPolicy,
    NetworkEgress,
    NetworkIngress,
    NetworkRuntimeConfig,
    TelemetryConfig,
)


@dataclass(frozen=True)
class ContainerId:
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or "\0" in self.value:
            raise MxcError(ErrorCode.MALFORMED_ID, "ContainerId requires text without NUL")
        prefix, separator, body = self.value.partition(":")
        if not prefix or not separator or not body:
            raise MxcError(ErrorCode.MALFORMED_ID, "ContainerId requires a backend prefix and body")

    @property
    def backend(self) -> str:
        prefix = self.value.partition(":")[0]
        if prefix == "wsb":
            raise MxcError(
                ErrorCode.UNSUPPORTED_CONTAINMENT,
                "Windows Sandbox identities require the Dev API",
            )
        backend = {"iso": "isolation_session", "wslc": "wslc"}.get(prefix)
        if backend is None:
            raise MxcError(ErrorCode.MALFORMED_ID, "Unknown typed lifecycle backend prefix")
        return backend

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, kw_only=True)
class DirectionalNetworkPolicy:
    egress: NetworkEgress | None = None
    ingress: NetworkIngress | None = None


@dataclass(frozen=True, kw_only=True)
class IsolationSessionEgress:
    default: Literal["allow"] = "allow"


@dataclass(frozen=True, kw_only=True)
class IsolationSessionIngress:
    default: Literal["allow"] = "allow"
    host_loopback: Literal["allow"] = "allow"


@dataclass(frozen=True, kw_only=True)
class IsolationSessionNetwork:
    egress: IsolationSessionEgress = field(default_factory=IsolationSessionEgress)
    ingress: IsolationSessionIngress = field(default_factory=IsolationSessionIngress)


@dataclass(frozen=True, kw_only=True)
class IsolationSessionProvisionRequest:
    network: IsolationSessionNetwork
    app_id: str | None = None


@dataclass(frozen=True, kw_only=True)
class WslcProvisionRequest:
    filesystem: FilesystemPolicy | None = None
    network: DirectionalNetworkPolicy | None = None
    image: str | None = None
    image_tar_path: str | None = None


ProvisionRequest = IsolationSessionProvisionRequest | WslcProvisionRequest


@dataclass(frozen=True, kw_only=True)
class ProcessNetworkConfig:
    runtime_config: NetworkRuntimeConfig | None = None


@dataclass(frozen=True, kw_only=True)
class ExecutionRequest:
    command: str
    working_directory: str | None = None
    environment: Mapping[str, str] | None = None
    inherit_default_environment: bool | None = None
    timeout_ms: int | None = None
    network: ProcessNetworkConfig | None = None


@dataclass(frozen=True, kw_only=True)
class ProvisionOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class StartOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class StopOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class DeprovisionOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class RunInContainerOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class SpawnInContainerOptions:
    telemetry: TelemetryConfig | None = None


@dataclass(frozen=True, kw_only=True)
class PtySize:
    rows: int = 24
    columns: int = 80


@dataclass(frozen=True, kw_only=True)
class SpawnWithPtyOptions:
    telemetry: TelemetryConfig | None = None
    size: PtySize = field(default_factory=PtySize)


@dataclass(frozen=True, kw_only=True)
class SpawnInContainerWithPtyOptions:
    telemetry: TelemetryConfig | None = None
    size: PtySize = field(default_factory=PtySize)


@dataclass(frozen=True)
class IsolationSessionProvisionMetadata:
    agent_user_name: str
    agent_user_sid: str
    ephemeral_workspace_path: str


@dataclass(frozen=True)
class ProvisionResult:
    container_id: ContainerId
    metadata: IsolationSessionProvisionMetadata | None = None
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class LifecycleResult:
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationResult:
    warnings: tuple[str, ...] = ()
