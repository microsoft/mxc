from .._lifecycle import (
    envelope,
    provision_envelope,
    provision_result,
    state_json,
    unwrap,
    warnings,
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
    StartOptions,
    StopOptions,
    ValidationResult,
)
from .._models import model
from .._process import MxcProcess, capture, spawn_json
from .._pty import MxcPtyProcess, spawn_pty_json
from .._types import ExecutionResult


def provision_container(
    request: ProvisionRequest,
    options: ProvisionOptions | None = None,
) -> ProvisionResult:
    selected = options if options is not None else ProvisionOptions()
    model(selected, ProvisionOptions)
    return provision_result(unwrap(state_json(provision_envelope(request, selected.telemetry))))


def validate_provision(
    request: ProvisionRequest,
    options: ProvisionOptions | None = None,
) -> ValidationResult:
    selected = options if options is not None else ProvisionOptions()
    model(selected, ProvisionOptions)
    return ValidationResult(
        warnings(
            unwrap(
                state_json(
                    provision_envelope(request, selected.telemetry),
                    dry_run=True,
                )
            )
        )
    )


def start_container(
    container_id: ContainerId,
    options: StartOptions | None = None,
) -> LifecycleResult:
    selected = options if options is not None else StartOptions()
    model(selected, StartOptions)
    return LifecycleResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "start", selected.telemetry),
                )
            )
        )
    )


def stop_container(
    container_id: ContainerId,
    options: StopOptions | None = None,
) -> LifecycleResult:
    selected = options if options is not None else StopOptions()
    model(selected, StopOptions)
    return LifecycleResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "stop", selected.telemetry),
                )
            )
        )
    )


def deprovision_container(
    container_id: ContainerId,
    options: DeprovisionOptions | None = None,
) -> LifecycleResult:
    selected = options if options is not None else DeprovisionOptions()
    model(selected, DeprovisionOptions)
    return LifecycleResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "deprovision", selected.telemetry),
                )
            )
        )
    )


def validate_start(
    container_id: ContainerId,
    options: StartOptions | None = None,
) -> ValidationResult:
    selected = options if options is not None else StartOptions()
    model(selected, StartOptions)
    return ValidationResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "start", selected.telemetry),
                    dry_run=True,
                )
            )
        )
    )


def validate_stop(
    container_id: ContainerId,
    options: StopOptions | None = None,
) -> ValidationResult:
    selected = options if options is not None else StopOptions()
    model(selected, StopOptions)
    return ValidationResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "stop", selected.telemetry),
                    dry_run=True,
                )
            )
        )
    )


def validate_deprovision(
    container_id: ContainerId,
    options: DeprovisionOptions | None = None,
) -> ValidationResult:
    selected = options if options is not None else DeprovisionOptions()
    model(selected, DeprovisionOptions)
    return ValidationResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "deprovision", selected.telemetry),
                    dry_run=True,
                )
            )
        )
    )


def spawn_in_container(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: SpawnInContainerOptions | None = None,
) -> MxcProcess:
    selected = options if options is not None else SpawnInContainerOptions()
    model(selected, SpawnInContainerOptions)
    return spawn_json(
        envelope(container_id, "exec", selected.telemetry, request),
        timeout_ms=request.timeout_ms,
        symbol="mxc_exec_state_aware_json",
    )


def run_in_container(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: RunInContainerOptions | None = None,
) -> ExecutionResult:
    with _spawn_for_run(container_id, request, options) as process:
        return capture(process)


def _spawn_for_run(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: RunInContainerOptions | None = None,
) -> MxcProcess:
    selected = options if options is not None else RunInContainerOptions()
    model(selected, RunInContainerOptions)
    return spawn_json(
        envelope(container_id, "exec", selected.telemetry, request),
        timeout_ms=request.timeout_ms,
        symbol="mxc_exec_state_aware_for_run_json",
    )


def validate_process(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: SpawnInContainerOptions | None = None,
) -> ValidationResult:
    selected = options if options is not None else SpawnInContainerOptions()
    model(selected, SpawnInContainerOptions)
    return ValidationResult(
        warnings(
            unwrap(
                state_json(
                    envelope(container_id, "exec", selected.telemetry, request),
                    dry_run=True,
                )
            )
        )
    )


def spawn_in_container_with_pty(
    container_id: ContainerId,
    request: ExecutionRequest,
    options: SpawnInContainerWithPtyOptions | None = None,
) -> MxcPtyProcess:
    selected = options if options is not None else SpawnInContainerWithPtyOptions()
    model(selected, SpawnInContainerWithPtyOptions)
    return spawn_pty_json(
        envelope(container_id, "exec", selected.telemetry, request),
        selected.size,
        timeout_ms=request.timeout_ms,
        existing=True,
    )
