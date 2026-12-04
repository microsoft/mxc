"""Async adapters for caller-authored MXC request JSON."""

import json

from ..._async import (
    AsyncMxcProcess,
    AsyncMxcPtyProcess,
    capture_async,
    capture_call,
    lifecycle_call,
    owned_call,
)
from ..._dev_types import (
    JsonOptions,
    PolicyFailures,
    PolicyPreparationOptions,
    PreparedPolicyRequest,
    PtyJsonOptions,
    SpawnExtendedJsonOptions,
)
from ..._process import MxcProcess
from ..._types import ExecutionResult
from . import (
    _spawn_for_run,
    deprovision_container_json as _deprovision,
    prepare_policy_json as _prepare,
    provision_container_json as _provision,
    run_json as _run,
    spawn_in_container_json as _exec,
    spawn_in_container_with_pty_json as _exec_pty,
    spawn_json as _spawn,
    spawn_with_extended_options_json as _extended,
    spawn_with_pty_json as _pty,
    start_container_json as _start,
    stop_container_json as _stop,
    validate_deprovision_json as _validate_deprovision,
    validate_process_json as _validate_process,
    validate_provision_json as _validate_provision,
    validate_start_json as _validate_start,
    validate_stop_json as _validate_stop,
)


async def run_json(value: str, options: JsonOptions | None = None) -> ExecutionResult:
    return await capture_call(lambda: _run(value, options))


async def spawn_json(value: str, options: JsonOptions | None = None) -> AsyncMxcProcess:
    return AsyncMxcProcess(await owned_call(lambda: _spawn(value, options), MxcProcess.close))


async def spawn_with_extended_options_json(
    value: str,
    options: SpawnExtendedJsonOptions | None = None,
) -> AsyncMxcProcess:
    return AsyncMxcProcess(await owned_call(lambda: _extended(value, options), MxcProcess.close))


async def spawn_with_pty_json(
    value: str,
    options: PtyJsonOptions | None = None,
) -> AsyncMxcPtyProcess:
    return AsyncMxcPtyProcess(await owned_call(lambda: _pty(value, options), MxcProcess.close))


async def provision_container_json(value: str, options: JsonOptions | None = None) -> str:
    def rollback(response: str) -> object:
        source, result = json.loads(value), json.loads(response)
        return _deprovision(
            json.dumps(
                {
                    "version": source["version"],
                    "phase": "deprovision",
                    "sandboxId": result["result"]["sandboxId"],
                }
            ),
            options,
        )

    return await lifecycle_call(lambda: _provision(value, options), rollback)


async def start_container_json(value: str, options: JsonOptions | None = None) -> str:
    return await lifecycle_call(lambda: _start(value, options), lambda _: None)


async def stop_container_json(value: str, options: JsonOptions | None = None) -> str:
    return await lifecycle_call(lambda: _stop(value, options), lambda _: None)


async def deprovision_container_json(value: str, options: JsonOptions | None = None) -> str:
    return await lifecycle_call(lambda: _deprovision(value, options), lambda _: None)


async def validate_provision_json(value: str, options: JsonOptions | None = None) -> str:
    return await owned_call(lambda: _validate_provision(value, options), lambda _: None)


async def validate_start_json(value: str, options: JsonOptions | None = None) -> str:
    return await owned_call(lambda: _validate_start(value, options), lambda _: None)


async def validate_stop_json(value: str, options: JsonOptions | None = None) -> str:
    return await owned_call(lambda: _validate_stop(value, options), lambda _: None)


async def validate_deprovision_json(value: str, options: JsonOptions | None = None) -> str:
    return await owned_call(lambda: _validate_deprovision(value, options), lambda _: None)


async def validate_process_json(value: str, options: JsonOptions | None = None) -> str:
    return await owned_call(lambda: _validate_process(value, options), lambda _: None)


async def run_in_container_json(value: str, options: JsonOptions | None = None) -> ExecutionResult:
    process = await owned_call(lambda: _spawn_for_run(value, options), MxcProcess.close)
    return await capture_async(process)


async def spawn_in_container_json(
    value: str, options: JsonOptions | None = None
) -> AsyncMxcProcess:
    return AsyncMxcProcess(await owned_call(lambda: _exec(value, options), MxcProcess.close))


async def spawn_in_container_with_pty_json(
    value: str,
    options: PtyJsonOptions | None = None,
) -> AsyncMxcPtyProcess:
    return AsyncMxcPtyProcess(await owned_call(lambda: _exec_pty(value, options), MxcProcess.close))


async def prepare_policy_json(
    value: str,
    failures: PolicyFailures,
    options: PolicyPreparationOptions | None = None,
) -> PreparedPolicyRequest:
    return await owned_call(lambda: _prepare(value, failures, options), lambda _: None)
