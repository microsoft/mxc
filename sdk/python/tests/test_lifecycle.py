import asyncio
import json
import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from mxc._lifecycle import envelope, provision_envelope
from mxc.v1 import (
    ContainerId,
    DirectionalNetworkPolicy,
    ErrorCode,
    ExecutionRequest,
    IsolationSessionNetwork,
    IsolationSessionProvisionRequest,
    MxcError,
    NetworkEgress,
    NetworkIngress,
    NetworkRuntimeConfig,
    ProcessNetworkConfig,
    WslcProvisionRequest,
    aio,
    deprovision_container,
    get_available_backends,
    provision_container,
    run_in_container,
    spawn_in_container,
    start_container,
    stop_container,
    validate_process,
    validate_provision,
    validate_start,
)


def lifecycle_request(backend):
    return (
        IsolationSessionProvisionRequest(network=IsolationSessionNetwork())
        if backend == "isolation_session"
        else WslcProvisionRequest(
            image=os.environ.get("MXC_WSLC_TEST_IMAGE", "alpine:latest"),
            network=DirectionalNetworkPolicy(
                egress=NetworkEgress(default="allow"),
                ingress=NetworkIngress(default="allow", host_loopback="allow"),
            ),
        )
    )


def test_typed_lifecycle_envelopes_preserve_phase_fields():
    provision = json.loads(
        provision_envelope(
            IsolationSessionProvisionRequest(
                network=IsolationSessionNetwork(),
                app_id="",
            )
        )
    )
    assert provision["containment"] == "isolation_session"
    assert provision["isolationSession"] == {"provision": {"appId": ""}}
    assert provision["network"] == {
        "egress": {"default": "allow"},
        "ingress": {"default": "allow", "hostLoopback": "allow"},
    }
    execution = json.loads(
        envelope(
            ContainerId("wslc:opaque"),
            "exec",
            request=ExecutionRequest(
                command="echo x",
                environment={},
                inherit_default_environment=False,
                network=ProcessNetworkConfig(
                    runtime_config=NetworkRuntimeConfig(
                        network_proxy="http://proxy.test:8080",
                    )
                ),
            ),
        )
    )
    assert execution["process"]["env"] == []
    assert execution["process"]["inheritDefaultEnv"] is False
    assert execution["runtimeConfig"] == {"networkProxy": "http://proxy.test:8080"}
    assert "wslc" not in execution and "containment" not in execution


@pytest.mark.parametrize("value", ["", "iso:", ":body", "not-an-id", "iso:a\0b"])
def test_malformed_id_is_rejected(value):
    with pytest.raises(MxcError) as error:
        ContainerId(value)
    assert error.value.code == ErrorCode.MALFORMED_ID


def test_experimental_identity_is_not_accepted_by_typed_api():
    with pytest.raises(MxcError) as error:
        envelope(ContainerId("wsb:opaque"), "start")
    assert error.value.code == ErrorCode.UNSUPPORTED_CONTAINMENT


def test_runtime_network_is_not_accepted_on_isolation_session_exec():
    with pytest.raises(MxcError):
        envelope(
            ContainerId("iso:opaque"),
            "exec",
            request=ExecutionRequest(
                command="echo x",
                network=ProcessNetworkConfig(),
            ),
        )


def test_provision_response_is_owned_and_validation_does_not_allocate(monkeypatch):
    from mxc.v1 import lifecycle

    calls = []

    def dispatch(request, **options):
        calls.append((json.loads(request), options))
        if options.get("dry_run"):
            return '{"result":{"warnings":["validated"]}}'
        return '{"result":{"sandboxId":"wslc:opaque","warnings":["created"]}}'

    monkeypatch.setattr(lifecycle, "state_json", dispatch)
    result = provision_container(WslcProvisionRequest(image="alpine:latest"))
    assert result.container_id == ContainerId("wslc:opaque")
    assert result.warnings == ("created",)
    assert validate_provision(WslcProvisionRequest()).warnings == ("validated",)
    assert calls[0][0]["wslc"] == {"provision": {"image": "alpine:latest"}}
    assert calls[1][1]["dry_run"] is True


@pytest.mark.native
def test_native_lifecycle_error_crosses_abi_with_its_code():
    with pytest.raises(MxcError) as error:
        start_container(ContainerId("iso:not-a-real-container"))
    assert error.value.code in (
        ErrorCode.MALFORMED_ID,
        ErrorCode.BACKEND_UNAVAILABLE,
        ErrorCode.UNSUPPORTED_CONTAINMENT,
        ErrorCode.STALE_ID,
        ErrorCode.NOT_PROVISIONED,
    )


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.parametrize("backend", ["isolation_session", "wslc"])
def test_real_container_lifecycle(backend):
    required = os.environ.get("MXC_PYTHON_LIFECYCLE_BACKEND")
    available = {value.backend for value in get_available_backends()}
    if backend not in available:
        if required == backend:
            pytest.fail(f"Required lifecycle backend unavailable: {backend}")
        pytest.skip(f"Lifecycle backend unavailable: {backend}")
    request = lifecycle_request(backend)
    validate_provision(request)
    result = provision_container(request)
    identity = result.container_id
    try:
        validate_start(identity)
        start_container(identity)
        try:
            command = (
                rf"{os.environ['SystemRoot']}\System32\cmd.exe /c echo lifecycle_ok"
                if backend == "isolation_session"
                else "echo lifecycle_ok"
            )
            execution = ExecutionRequest(command=command, timeout_ms=10000)
            validate_process(identity, execution)
            assert "lifecycle_ok" in run_in_container(identity, execution).stdout
            with spawn_in_container(identity, execution) as process:
                output = process.standard_output
                assert output is not None
                assert b"lifecycle_ok" in output.read()
                assert process.wait().exit_code == 0
            from mxc.v1 import dev

            captured = dev.run_in_container_json(
                json.dumps(
                    {
                        "version": "1.0.0",
                        "phase": "exec",
                        "sandboxId": str(identity),
                        "process": {"commandLine": command, "timeout": 10000},
                    }
                )
            )
            assert captured.exit_code == 0 and "lifecycle_ok" in captured.stdout
        finally:
            stop_container(identity)
    finally:
        deprovision_container(identity)


@pytest.mark.native
@pytest.mark.functional
async def test_real_container_lifecycle_allows_interrupting_execution_during_stop(monkeypatch):
    import mxc._async as implementation

    required = os.environ.get("MXC_PYTHON_LIFECYCLE_BACKEND")
    if required not in (None, "wslc"):
        pytest.skip("WSLC-specific active-execution teardown")
    if "wslc" not in {value.backend for value in get_available_backends()}:
        if required == "wslc":
            pytest.fail("Required WSLC lifecycle backend unavailable")
        pytest.skip("WSLC lifecycle backend unavailable")
    result = await aio.provision_container(lifecycle_request("wslc"))
    identity = result.container_id
    started = stopped = False
    try:
        await aio.start_container(identity)
        started = True
        with ThreadPoolExecutor(max_workers=1) as controls:
            monkeypatch.setattr(implementation, "_CONTROL", controls)
            async with await aio.spawn_in_container(
                identity, ExecutionRequest(command="sleep 30", timeout_ms=0)
            ) as process:
                stopping = asyncio.create_task(aio.stop_container(identity))
                killing = None
                try:
                    await asyncio.sleep(0.1)
                    assert not stopping.done()
                    killing = asyncio.create_task(process.kill())
                    done, _ = await asyncio.wait({killing}, timeout=2)
                    assert done, "WSLC stop blocked interruption of its active execution"
                    await killing
                finally:
                    if killing is None or not killing.done():
                        await asyncio.to_thread(process._process.kill)
                    if killing is not None:
                        await asyncio.gather(killing, return_exceptions=True)
                    await stopping
                    stopped = True
    finally:
        try:
            if started and not stopped:
                await asyncio.to_thread(stop_container, identity)
        finally:
            await asyncio.to_thread(deprovision_container, identity)
