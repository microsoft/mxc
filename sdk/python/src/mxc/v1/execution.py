from .._lifecycle_types import SpawnWithPtyOptions
from .._models import model
from .._process import MxcProcess, capture, spawn_json
from .._pty import MxcPtyProcess, spawn_pty_json
from .._requests import prepare
from .._types import (
    ContainerRequest,
    ExecutionResult,
    RunOptions,
    SpawnExtendedOptions,
    SpawnOptions,
)


def run(request: ContainerRequest, options: RunOptions | None = None) -> ExecutionResult:
    selected = options if options is not None else RunOptions()
    model(selected, RunOptions)
    with spawn_json(prepare(request, selected.telemetry), timeout_ms=request.timeout_ms) as process:
        return capture(process)


def spawn(request: ContainerRequest, options: SpawnOptions | None = None) -> MxcProcess:
    selected = options if options is not None else SpawnOptions()
    model(selected, SpawnOptions)
    return spawn_json(prepare(request, selected.telemetry), timeout_ms=request.timeout_ms)


def spawn_with_extended_options(
    request: ContainerRequest,
    options: SpawnExtendedOptions | None = None,
) -> MxcProcess:
    selected = options if options is not None else SpawnExtendedOptions()
    model(selected, SpawnExtendedOptions)
    return spawn_json(
        prepare(request, selected.telemetry),
        timeout_ms=request.timeout_ms,
        stdio=selected.stdio,
    )


def spawn_with_pty(
    request: ContainerRequest,
    options: SpawnWithPtyOptions | None = None,
) -> MxcPtyProcess:
    selected = options if options is not None else SpawnWithPtyOptions()
    model(selected, SpawnWithPtyOptions)
    return spawn_pty_json(
        prepare(request, selected.telemetry),
        selected.size,
        timeout_ms=request.timeout_ms,
    )
