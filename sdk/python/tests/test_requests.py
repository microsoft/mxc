import json
import types
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Union, get_args, get_origin, get_type_hints

import pytest

from mxc._models import camel
from mxc._requests import prepare
from mxc.v1 import (
    Bubblewrap,
    ContainerRequest,
    ErrorCode,
    FilesystemPolicy,
    IsolationSession,
    Lxc,
    LxcConfig,
    MxcError,
    Process,
    ProcessContainer,
    ProcessContainerConfig,
    RunOptions,
    Seatbelt,
    SeatbeltConfig,
    TelemetryConfig,
    Wslc,
    WslcConfig,
    run,
)

FIXTURES = Path(__file__).resolve().parents[3] / "tests/policy/sdk-v1"


def hydrate(annotation, value):
    if get_origin(annotation) in (types.UnionType, Union):
        if value is None:
            return None
        annotation = next(option for option in get_args(annotation) if option is not type(None))
    if isinstance(value, list):
        return [hydrate(get_args(annotation)[0], item) for item in value]
    if isinstance(annotation, type) and is_dataclass(annotation):
        hints = get_type_hints(annotation)
        return annotation(
            **{
                field.name: hydrate(
                    hints[field.name], value[field.metadata.get("json", camel(field.name))]
                )
                for field in fields(annotation)
                if field.metadata.get("json", camel(field.name)) in value
            }
        )
    return value


@pytest.mark.parametrize("file", sorted((FIXTURES / "input").glob("*.json")), ids=lambda p: p.stem)
def test_shared_v1_mapping(file):
    fixture = json.loads(file.read_text())
    source = fixture["containment"]
    kind = source["kind"]
    if kind == "processContainer":
        config = {**source}
        config.pop("kind")
        if "allowedProxyPeer" in config:
            config["network"] = {"allowedProxyPeer": config.pop("allowedProxyPeer")}
        containment = ProcessContainer(config=hydrate(ProcessContainerConfig, config))
    elif kind == "seatbelt":
        containment = Seatbelt(config=hydrate(SeatbeltConfig, source))
    elif kind == "lxc":
        containment = Lxc(config=hydrate(LxcConfig, source))
    elif kind == "wslc":
        config = {**source}
        if "portMappings" in config:
            config["portMappings"] = [
                {"windowsPort": pair[0], "containerPort": pair[1], "protocol": "tcp"}
                for pair in config["portMappings"]
            ]
        containment = Wslc(config=hydrate(WslcConfig, config))
    else:
        containment = {
            "process": Process,
            "bubblewrap": Bubblewrap,
            "isolationSession": IsolationSession,
        }[kind]()
    source_request = {**fixture.get("policy", {}), **fixture}
    source_request["inheritDefaultEnvironment"] = fixture.get("inheritDefaultEnv")
    request = hydrate(ContainerRequest, {**source_request, "containment": {}})
    # Containment is a closed union, not the fixture's language-neutral descriptor.
    from dataclasses import replace

    request = replace(request, containment=containment)
    telemetry = TelemetryConfig(enabled=fixture["telemetry"]) if "telemetry" in fixture else None
    actual = json.loads(prepare(request, telemetry))
    expected = json.loads((FIXTURES / "expected" / file.name).read_text())
    assert actual == expected


@pytest.mark.parametrize(
    "value",
    [
        ContainerRequest(command=""),
        ContainerRequest(command="echo x", timeout_ms=True),
        ContainerRequest(command="echo x", timeout_ms=-1),
        ContainerRequest(command="echo x", filesystem={"readonlyPaths": ["/"]}),
        ContainerRequest(command="echo x", filesystem=FilesystemPolicy(readonly_paths="/**")),
        ContainerRequest(command="echo x", environment={"BAD=NAME": "value"}),
        ContainerRequest(command="echo x", environment={"NAME": 1}),
    ],
)
def test_invalid_typed_inputs_are_not_silently_dropped(value):
    with pytest.raises(MxcError) as error:
        prepare(value)
    assert error.value.code == ErrorCode.MALFORMED_REQUEST


def test_environment_and_false_presence():
    result = json.loads(
        prepare(
            ContainerRequest(
                command="echo x",
                environment={},
                inherit_default_environment=False,
            )
        )
    )
    assert result["process"]["env"] == []
    assert result["process"]["inheritDefaultEnv"] is False


@pytest.mark.native
def test_malformed_native_request_error_is_owned():
    from mxc._execution import run_json

    with pytest.raises(MxcError) as error:
        run_json("not json")
    assert error.value.code == ErrorCode.MALFORMED_REQUEST
    assert error.value.message


@pytest.mark.native
@pytest.mark.functional
def test_captured_execution_and_workload_exit(host_command):
    result = run(
        ContainerRequest(
            command=host_command("echo python_capture_ok"),
            timeout_ms=10000,
        ),
        RunOptions(telemetry=TelemetryConfig(enabled=False)),
    )
    assert result.exit_code == 0
    assert not result.timed_out
    assert "python_capture_ok" in result.stdout
    result = run(ContainerRequest(command=host_command("exit 7"), timeout_ms=10000))
    assert result.exit_code == 7
