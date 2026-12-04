"""Caller-authored MXC request JSON, separate from typed V1 authoring."""

import json

from ..._dev_types import (
    JsonOptions as JsonOptions,
    PolicyFailureDetail as PolicyFailureDetail,
    PolicyFailureResult as PolicyFailureResult,
    PolicyFailures as PolicyFailures,
    PolicyPreparationChange as PolicyPreparationChange,
    PolicyPreparationOptions as PolicyPreparationOptions,
    PreparedPolicyRequest as PreparedPolicyRequest,
    PtyJsonOptions as PtyJsonOptions,
    SpawnExtendedJsonOptions as SpawnExtendedJsonOptions,
)
from ..._errors import ErrorCode, MxcError
from ..._lifecycle import state_json
from ..._models import model
from ..._policy_preparation import (
    merge_policy_failures as merge_policy_failures,
    parse_json,
    parse_policy_failures as parse_policy_failures,
    parse_prepared_policy_request as parse_prepared_policy_request,
    policy_failures_from_error as policy_failures_from_error,
    prepare_policy_json as prepare_policy_json,
    serialize_policy_failures as serialize_policy_failures,
    serialize_prepared_policy_request as serialize_prepared_policy_request,
)
from ..._process import MxcProcess, capture, spawn_json as _spawn
from ..._pty import MxcPtyProcess, spawn_pty_json
from ..._types import ExecutionResult


def _timeout(request_json: str) -> int | None:
    value = parse_json(request_json, 32 * 1024 * 1024)
    if not isinstance(value, dict):
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Expected MXC request JSON object")
    process = value.get("process")
    timeout = process.get("timeout") if isinstance(process, dict) else None
    return timeout if type(timeout) is int and 0 < timeout <= 0xFFFF_FFFF else None


def _options(options: JsonOptions | None) -> JsonOptions:
    selected = options if options is not None else JsonOptions()
    model(selected, JsonOptions)
    return selected


def run_json(request_json: str, options: JsonOptions | None = None) -> ExecutionResult:
    with spawn_json(request_json, options) as process:
        return capture(process)


def spawn_json(request_json: str, options: JsonOptions | None = None) -> MxcProcess:
    selected = _options(options)
    return _spawn(request_json, selected.experimental, timeout_ms=_timeout(request_json))


def spawn_with_extended_options_json(
    request_json: str,
    options: SpawnExtendedJsonOptions | None = None,
) -> MxcProcess:
    selected = options if options is not None else SpawnExtendedJsonOptions()
    model(selected, SpawnExtendedJsonOptions)
    return _spawn(
        request_json,
        selected.experimental,
        timeout_ms=_timeout(request_json),
        stdio=selected.stdio,
    )


def spawn_with_pty_json(
    request_json: str,
    options: PtyJsonOptions | None = None,
) -> MxcPtyProcess:
    selected = options if options is not None else PtyJsonOptions()
    model(selected, PtyJsonOptions)
    return spawn_pty_json(
        request_json,
        selected.size,
        experimental=selected.experimental,
        timeout_ms=_timeout(request_json),
    )


def _phase(request_json: str, phase: str) -> None:
    _timeout(request_json)
    if json.loads(request_json).get("phase") != phase:
        raise MxcError(ErrorCode.MALFORMED_REQUEST, f"Expected a {phase} request")


def _state(
    request_json: str,
    phase: str,
    options: JsonOptions | None,
    *,
    dry_run: bool = False,
) -> str:
    selected = _options(options)
    _phase(request_json, phase)
    return state_json(request_json, dry_run=dry_run, experimental=selected.experimental)


def provision_container_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "provision", options)


def start_container_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "start", options)


def stop_container_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "stop", options)


def deprovision_container_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "deprovision", options)


def validate_provision_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "provision", options, dry_run=True)


def validate_start_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "start", options, dry_run=True)


def validate_stop_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "stop", options, dry_run=True)


def validate_deprovision_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "deprovision", options, dry_run=True)


def validate_process_json(request_json: str, options: JsonOptions | None = None) -> str:
    return _state(request_json, "exec", options, dry_run=True)


def _spawn_for_run(request_json: str, options: JsonOptions | None = None) -> MxcProcess:
    selected = _options(options)
    _phase(request_json, "exec")
    return _spawn(
        request_json,
        selected.experimental,
        timeout_ms=_timeout(request_json),
        symbol="mxc_exec_state_aware_for_run_json",
    )


def run_in_container_json(
    request_json: str,
    options: JsonOptions | None = None,
) -> ExecutionResult:
    with _spawn_for_run(request_json, options) as process:
        return capture(process)


def spawn_in_container_json(
    request_json: str,
    options: JsonOptions | None = None,
) -> MxcProcess:
    selected = _options(options)
    _phase(request_json, "exec")
    return _spawn(
        request_json,
        selected.experimental,
        timeout_ms=_timeout(request_json),
        symbol="mxc_exec_state_aware_json",
    )


def spawn_in_container_with_pty_json(
    request_json: str,
    options: PtyJsonOptions | None = None,
) -> MxcPtyProcess:
    selected = options if options is not None else PtyJsonOptions()
    model(selected, PtyJsonOptions)
    _phase(request_json, "exec")
    return spawn_pty_json(
        request_json,
        selected.size,
        experimental=selected.experimental,
        timeout_ms=_timeout(request_json),
        existing=True,
    )
