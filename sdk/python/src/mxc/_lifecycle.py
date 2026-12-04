import ctypes as C

from ._contract import SDK_CONTRACT_VERSION
from ._errors import ErrorCode, MxcError
from ._json import decode, object_value, string, strings
from ._lifecycle_types import (
    ContainerId,
    ExecutionRequest,
    IsolationSessionProvisionMetadata,
    IsolationSessionProvisionRequest,
    ProvisionRequest,
    ProvisionResult,
    WslcProvisionRequest,
)
from ._models import model
from ._native import SIGNATURES, StateResult, native, text, utf8
from ._requests import dump, process_fields
from ._types import TelemetryConfig

SIGNATURES.update(
    {
        "mxc_run_state_aware_json": (
            "i32",
            (
                "*const c_char",
                "i32",
                "i32",
                "*mut MxcStateAwareResult",
            ),
        ),
        "mxc_state_aware_result_free": ("()", ("*mut MxcStateAwareResult",)),
        **{
            symbol: (
                "i32",
                (
                    "*const c_char",
                    "i32",
                    "*mut *mut MxcSandbox",
                    "*mut MxcErrorDetail",
                ),
            )
            for symbol in (
                "mxc_exec_state_aware_json",
                "mxc_exec_state_aware_for_run_json",
                "mxc_exec_state_aware_capture_json",
            )
        },
    }
)


def state_json(request_json: str, *, dry_run: bool = False, experimental: bool = False) -> str:
    runtime = native()
    result = StateResult()
    try:
        status = runtime.function("mxc_run_state_aware_json")(
            utf8(request_json),
            int(dry_run),
            int(experimental),
            C.byref(result),
        )
        if status != 0:
            raise runtime.error(status, result.error)
        response = text(result.response_json_utf8)
        if response is None:
            raise MxcError(
                ErrorCode.BACKEND_ERROR, "Native lifecycle returned a null success result"
            )
        return response
    finally:
        runtime.function("mxc_state_aware_result_free")(C.byref(result))


def unwrap(response: str) -> dict[str, object]:
    envelope = object_value(decode(response), "lifecycle response")
    if "error" in envelope:
        error = object_value(envelope["error"], "lifecycle error")
        code = string(error.get("code"), "error code")
        try:
            known = ErrorCode(code)
        except ValueError:
            known = ErrorCode.BACKEND_ERROR
        raise MxcError(
            known,
            string(error.get("message"), "error message"),
            details=error.get("details"),
        )
    return object_value(envelope.get("result"), "lifecycle result")


def warnings(result: dict[str, object]) -> tuple[str, ...]:
    return strings(result.get("warnings", []), "lifecycle warnings")


def provision_envelope(
    request: ProvisionRequest,
    telemetry: TelemetryConfig | None = None,
) -> str:
    config = model(request, ProvisionRequest)
    if isinstance(request, IsolationSessionProvisionRequest):
        backend, section = "isolation_session", "isolationSession"
    elif isinstance(request, WslcProvisionRequest):
        backend, section = "wslc", "wslc"
    else:
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Expected a typed provision request")
    result: dict[str, object] = {
        "version": SDK_CONTRACT_VERSION,
        "phase": "provision",
        "containment": backend,
    }
    for key in ("network", "filesystem"):
        if key in config:
            result[key] = config.pop(key)
    if config:
        result[section] = {"provision": config}
    if telemetry is not None:
        result["telemetry"] = model(telemetry, TelemetryConfig)
    return dump(result)


def envelope(
    container_id: ContainerId,
    phase: str,
    telemetry: TelemetryConfig | None = None,
    request: ExecutionRequest | None = None,
) -> str:
    model(container_id, ContainerId)
    backend = container_id.backend
    result: dict[str, object] = {
        "version": SDK_CONTRACT_VERSION,
        "phase": phase,
        "sandboxId": container_id.value,
    }
    if request is not None:
        model(request, ExecutionRequest)
        result["process"] = process_fields(
            request.command,
            request.working_directory,
            request.environment,
            request.inherit_default_environment,
            request.timeout_ms,
        )
        if request.network is not None:
            if backend != "wslc":
                raise MxcError(ErrorCode.MALFORMED_REQUEST, "Runtime network is WSLC-exec-only")
            network = model(request.network, type(request.network))
            if "runtimeConfig" in network:
                result["runtimeConfig"] = network["runtimeConfig"]
    if telemetry is not None:
        result["telemetry"] = model(telemetry, TelemetryConfig)
    return dump(result)


def provision_result(value: dict[str, object]) -> ProvisionResult:
    identity = ContainerId(string(value.get("sandboxId"), "provision container ID"))
    identity.backend
    raw = value.get("metadata")
    metadata = None
    if raw is not None:
        if identity.backend != "isolation_session":
            raise MxcError(
                ErrorCode.BACKEND_ERROR, "Unexpected metadata for this lifecycle backend"
            )
        source = object_value(raw, "provision metadata")
        metadata = IsolationSessionProvisionMetadata(
            string(source.get("agentUserName"), "agent user name"),
            string(source.get("agentUserSid"), "agent user SID"),
            string(source.get("ephemeralWorkspacePath"), "workspace path"),
        )
    return ProvisionResult(identity, metadata, warnings(value))
