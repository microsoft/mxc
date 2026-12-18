import json
import uuid
from collections.abc import Mapping

from ._contract import SDK_CONTRACT_VERSION
from ._errors import ErrorCode, MxcError
from ._models import model, serialize
from ._types import (
    Bubblewrap,
    ContainerRequest,
    IsolationSession,
    Lxc,
    Process,
    ProcessContainer,
    Seatbelt,
    TelemetryConfig,
    Wslc,
)

_KINDS = {
    Process: "process",
    ProcessContainer: "processcontainer",
    Bubblewrap: "bubblewrap",
    Lxc: "lxc",
    Seatbelt: "seatbelt",
    Wslc: "wslc",
    IsolationSession: "isolation_session",
}


def dump(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def process_fields(
    command: str,
    working_directory: str | None,
    environment: Mapping[str, str] | None,
    inherit_default_environment: bool | None,
    timeout_ms: int | None,
) -> dict[str, object]:
    if not command:
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Command must be nonempty")
    if timeout_ms is not None and not 0 <= timeout_ms <= 0xFFFF_FFFF:
        raise MxcError(
            ErrorCode.MALFORMED_REQUEST, "timeout_ms must fit an unsigned 32-bit integer"
        )
    result: dict[str, object] = {"commandLine": command}
    if timeout_ms is not None:
        result["timeout"] = timeout_ms
    if working_directory is not None:
        result["cwd"] = working_directory
    if environment is not None:
        if any(not name or "=" in name or "\0" in name for name in environment):
            raise MxcError(ErrorCode.MALFORMED_REQUEST, "Environment names must be nonempty NAMEs")
        result["env"] = [f"{key}={value}" for key, value in environment.items()]
    if inherit_default_environment is not None:
        result["inheritDefaultEnv"] = inherit_default_environment
    return result


def prepare(request: ContainerRequest, telemetry: TelemetryConfig | None = None) -> str:
    model(request, ContainerRequest)
    kind = _KINDS[type(request.containment)]
    filesystem = model(request.filesystem, type(request.filesystem)) if request.filesystem else {}
    clear = filesystem.pop("clearPolicyOnExit", True)
    output: dict[str, object] = {
        "version": SDK_CONTRACT_VERSION,
        "containerId": request.container_name
        if request.container_name is not None
        else uuid.uuid4().hex,
        "containment": kind,
        "lifecycle": {"destroyOnExit": True, "preservePolicy": not clear},
        "process": process_fields(
            request.command,
            request.working_directory,
            request.environment,
            request.inherit_default_environment,
            request.timeout_ms if request.timeout_ms is not None else 0,
        ),
        "filesystem": {
            key: filesystem.get(key, [])
            for key in (
                "readwritePaths",
                "readonlyPaths",
                "deniedPaths",
            )
        },
    }
    if request.network is not None:
        network = model(request.network, type(request.network))
        runtime = network.pop("runtimeConfig", None)
        if network:
            output["network"] = network
        if runtime is not None:
            output["runtimeConfig"] = runtime
    if request.ui is not None:
        if kind == "isolation_session":
            raise MxcError(
                ErrorCode.MALFORMED_REQUEST, "IsolationSession does not enforce UI policy"
            )
        output["ui"] = {
            "disable": request.ui.disable,
            "clipboard": request.ui.clipboard or "none",
            "injection": request.ui.allow_input_injection or False,
        }
    if telemetry is not None:
        output["telemetry"] = model(telemetry, TelemetryConfig)
    if isinstance(request.containment, (ProcessContainer, Lxc, Seatbelt, Wslc)):
        config = (
            serialize(request.containment.config) if request.containment.config is not None else {}
        )
        assert isinstance(config, dict)
        if kind == "processcontainer":
            config = {"leastPrivilege": False, "capabilities": [], **config}
            if request.network and (
                request.network.egress is not None or request.network.ingress is not None
            ):
                config["capabilities"] = [
                    item
                    for item in config["capabilities"]
                    if item not in ("internetClient", "privateNetworkClientServer")
                ]
        elif kind == "lxc":
            config = {"distribution": "alpine", "release": "3.23", **config}
        elif isinstance(request.containment, Wslc):
            config = {"image": "alpine:latest", "gpu": False, **config}
            if request.containment.config and request.containment.config.port_mappings:
                config["portMappings"] = [
                    {**model(mapping, type(mapping)), "protocol": "tcp"}
                    for mapping in request.containment.config.port_mappings
                ]
        output["processContainer" if kind == "processcontainer" else kind] = config
    return dump(output)
