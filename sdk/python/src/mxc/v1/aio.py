"""Async V1 execution without blocking the asyncio event loop."""

from .._async import (
    AsyncMxcProcess as AsyncMxcProcess,
    AsyncMxcPtyProcess as AsyncMxcPtyProcess,
    AsyncReadStream as AsyncReadStream,
    AsyncWriteStream as AsyncWriteStream,
    capture_async,
    lifecycle_call,
    owned_call,
)
from .._lifecycle_types import (
    ContainerId,
    DeprovisionOptions,
    ExecutionRequest,
    LifecycleResult,
    ProvisionOptions,
    ProvisionRequest,
    ProvisionResult,
    RunInContainerOptions,
    SpawnInContainerOptions,
    SpawnInContainerWithPtyOptions,
    SpawnWithPtyOptions,
    StartOptions,
    StopOptions,
    ValidationResult,
)
from .._models import model
from .._probe import ProbeOutput
from .._process import MxcProcess
from .._telemetry import TelemetryConsentOutcome, TelemetryConsentPresenter, TelemetryConsentStatus
from .._types import (
    ContainerRequest,
    ExecutionResult,
    RunOptions,
    SpawnExtendedOptions,
    SpawnOptions,
)
from . import (
    get_available_backends as _backends,
    get_platform_support as _support,
    get_telemetry_consent_status as _consent_status,
    lifecycle as _lifecycle,
    probe as _probe,
    request_telemetry_consent as _request_consent,
    withdraw_telemetry_consent as _withdraw_consent,
)
from .execution import (
    spawn as _spawn,
    spawn_with_extended_options as _spawn_extended,
    spawn_with_pty as _spawn_pty,
)
from .platform import AvailableBackend, PlatformSupport


async def spawn(
    request: ContainerRequest,
    options: SpawnOptions | None = None,
) -> AsyncMxcProcess:
    process = await owned_call(lambda: _spawn(request, options), MxcProcess.close)
    return AsyncMxcProcess(process)


async def spawn_with_extended_options(
    request: ContainerRequest,
    options: SpawnExtendedOptions | None = None,
) -> AsyncMxcProcess:
    process = await owned_call(lambda: _spawn_extended(request, options), MxcProcess.close)
    return AsyncMxcProcess(process)


async def run(request: ContainerRequest, options: RunOptions | None = None) -> ExecutionResult:
    selected = options if options is not None else RunOptions()
    model(selected, RunOptions)
    process = await owned_call(
        lambda: _spawn(request, SpawnOptions(telemetry=selected.telemetry)),
        MxcProcess.close,
    )
    return await capture_async(process)


async def spawn_with_pty(
    request: ContainerRequest,
    options: SpawnWithPtyOptions | None = None,
) -> AsyncMxcPtyProcess:
    process = await owned_call(lambda: _spawn_pty(request, options), MxcProcess.close)
    return AsyncMxcPtyProcess(process)


async def provision_container(
    request: ProvisionRequest,
    options: ProvisionOptions | None = None,
) -> ProvisionResult:
    return await lifecycle_call(
        lambda: _lifecycle.provision_container(request, options),
        lambda value: _lifecycle.deprovision_container(value.container_id),
    )


async def start_container(
    container_id: ContainerId,
    options: StartOptions | None = None,
) -> LifecycleResult:
    return await lifecycle_call(
        lambda: _lifecycle.start_container(container_id, options), lambda _: None
    )


async def stop_container(
    container_id: ContainerId,
    options: StopOptions | None = None,
) -> LifecycleResult:
    return await lifecycle_call(
        lambda: _lifecycle.stop_container(container_id, options), lambda _: None
    )


async def deprovision_container(
    container_id: ContainerId,
    options: DeprovisionOptions | None = None,
) -> LifecycleResult:
    return await lifecycle_call(
        lambda: _lifecycle.deprovision_container(container_id, options), lambda _: None
    )


async def spawn_in_container(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: SpawnInContainerOptions | None = None,
) -> AsyncMxcProcess:
    process = await owned_call(
        lambda: _lifecycle.spawn_in_container(container_id, request, options),
        MxcProcess.close,
    )
    return AsyncMxcProcess(process)


async def run_in_container(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: RunInContainerOptions | None = None,
) -> ExecutionResult:
    process = await owned_call(
        lambda: _lifecycle._spawn_for_run(container_id, request, options),
        MxcProcess.close,
    )
    return await capture_async(process)


async def spawn_in_container_with_pty(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: SpawnInContainerWithPtyOptions | None = None,
) -> AsyncMxcPtyProcess:
    process = await owned_call(
        lambda: _lifecycle.spawn_in_container_with_pty(container_id, request, options),
        MxcProcess.close,
    )
    return AsyncMxcPtyProcess(process)


async def validate_provision(
    request: ProvisionRequest,
    options: ProvisionOptions | None = None,
) -> ValidationResult:
    return await owned_call(lambda: _lifecycle.validate_provision(request, options), lambda _: None)


async def validate_start(
    container_id: ContainerId,
    options: StartOptions | None = None,
) -> ValidationResult:
    return await owned_call(
        lambda: _lifecycle.validate_start(container_id, options), lambda _: None
    )


async def validate_stop(
    container_id: ContainerId,
    options: StopOptions | None = None,
) -> ValidationResult:
    return await owned_call(lambda: _lifecycle.validate_stop(container_id, options), lambda _: None)


async def validate_deprovision(
    container_id: ContainerId,
    options: DeprovisionOptions | None = None,
) -> ValidationResult:
    return await owned_call(
        lambda: _lifecycle.validate_deprovision(container_id, options),
        lambda _: None,
    )


async def validate_process(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: SpawnInContainerOptions | None = None,
) -> ValidationResult:
    return await owned_call(
        lambda: _lifecycle.validate_process(container_id, request, options),
        lambda _: None,
    )


async def get_platform_support() -> PlatformSupport:
    return await owned_call(_support, lambda _: None)


async def get_available_backends() -> tuple[AvailableBackend, ...]:
    return await owned_call(_backends, lambda _: None)


async def probe(request: ContainerRequest | None = None) -> ProbeOutput:
    return await owned_call(lambda: _probe(request), lambda _: None)


async def get_telemetry_consent_status() -> TelemetryConsentStatus:
    return await owned_call(_consent_status, lambda _: None)


async def request_telemetry_consent(
    presenter: TelemetryConsentPresenter,
    locale: str | None = None,
) -> TelemetryConsentOutcome:
    return await owned_call(lambda: _request_consent(presenter, locale), lambda _: None)


async def withdraw_telemetry_consent() -> TelemetryConsentOutcome:
    return await owned_call(_withdraw_consent, lambda _: None)
