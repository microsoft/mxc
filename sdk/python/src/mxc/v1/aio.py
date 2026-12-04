"""Async V1 execution without blocking the asyncio event loop."""

from .._async import (
    AsyncMxcProcess as AsyncMxcProcess,
    AsyncReadStream as AsyncReadStream,
    AsyncWriteStream as AsyncWriteStream,
    capture_async,
    owned_call,
)
from .._models import model
from .._process import MxcProcess
from .._types import (
    ContainerRequest,
    ExecutionResult,
    RunOptions,
    SpawnExtendedOptions,
    SpawnOptions,
)
from .execution import spawn as _spawn, spawn_with_extended_options as _spawn_extended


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
