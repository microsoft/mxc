import json
import os
from dataclasses import replace

import pytest

from mxc._requests import prepare
from mxc.v1 import ContainerRequest, ErrorCode, MxcError, dev
from mxc.v1.dev import (
    JsonOptions,
    PolicyFailureDetail,
    PolicyFailureResult,
    PolicyFailures,
    PolicyPreparationChange,
    PreparedPolicyRequest,
    merge_policy_failures,
    parse_policy_failures,
    parse_prepared_policy_request,
    serialize_policy_failures,
    serialize_prepared_policy_request,
)


def observations(decimal="18446744073709551615", resource=""):
    return PolicyFailures(
        format_version=1,
        results=(
            PolicyFailureResult(
                version=1,
                minimum_reader_version=1,
                outcome=0xFFFF_FFFF,
                details=(
                    PolicyFailureDetail(
                        failure_class=0xFFFF_FFFF,
                        failure_reason=2,
                        required_action=2,
                        resource_kind=1,
                        value_kind=1,
                        flags=0xFFFF_FFFF,
                        requested_value=decimal,
                        required_value="0",
                        resource=resource,
                    ),
                ),
            ),
        ),
    )


def test_observation_storage_preserves_unknown_codes_uint64_and_resource_presence():
    value = observations()
    parsed = parse_policy_failures(serialize_policy_failures(value))
    assert parsed == value
    absent = observations(resource=None)
    assert (
        "resource" not in json.loads(serialize_policy_failures(absent))["results"][0]["details"][0]
    )
    assert parsed.results[0].details[0].resource == ""
    normalized = observations("00042")
    merged = merge_policy_failures(normalized, observations("42"))
    assert len(merged.results) == 1
    assert merged.results[0].details[0].requested_value == "00042"


@pytest.mark.parametrize(
    "value",
    [
        '{"formatVersion":1,"formatVersion":1,"results":[]}',
        '{"formatVersion":2,"results":[]}',
        '{"formatVersion":1,"results":[],"extra":true}',
    ],
)
def test_invalid_observation_storage_is_rejected(value):
    with pytest.raises(MxcError) as error:
        parse_policy_failures(value)
    assert error.value.code == ErrorCode.MALFORMED_REQUEST


@pytest.mark.parametrize("decimal", ["-1", "18446744073709551616", "1.5", ""])
def test_invalid_unsigned_observation_values(decimal):
    with pytest.raises(MxcError):
        serialize_policy_failures(observations(decimal))


def test_preparation_storage_distinguishes_null_from_absence_and_checks_json():
    value = PreparedPolicyRequest(
        request_json='{"version":"1.0.0"}',
        changes=(
            PolicyPreparationChange(operation="add", path="/a~1b", before=None, after=None),
            PolicyPreparationChange(operation="replace", path="", before=None, after={"x": 1}),
        ),
    )
    assert parse_prepared_policy_request(serialize_prepared_policy_request(value)) == value
    with pytest.raises(MxcError):
        serialize_prepared_policy_request(
            replace(
                value,
                changes=(
                    PolicyPreparationChange(operation="remove", path="/a", before=1, after=2),
                ),
            )
        )
    cycle = []
    cycle.append(cycle)
    with pytest.raises(MxcError):
        serialize_prepared_policy_request(
            replace(
                value,
                changes=(
                    PolicyPreparationChange(
                        operation="replace", path="/a", before=None, after=cycle
                    ),
                ),
            )
        )


@pytest.mark.parametrize("snapshot", [{1: "first", "1": "second"}, {False: "value"}])
def test_preparation_storage_rejects_non_string_object_keys(snapshot):
    value = PreparedPolicyRequest(
        request_json='{"version":"1.0.0"}',
        changes=(
            PolicyPreparationChange(operation="add", path="/value", before=None, after=snapshot),
        ),
    )
    with pytest.raises(MxcError, match="keys must be strings"):
        serialize_prepared_policy_request(value)


def test_dev_preserves_original_json_and_separate_authorization(monkeypatch):
    value = '\n { "version": "1.1.0-alpha", "process": {"commandLine":"true"} } \n'
    calls = []
    monkeypatch.setattr(dev, "_spawn", lambda *args, **kwargs: calls.append((args, kwargs)))
    dev.spawn_json(value)
    dev.spawn_json(value, JsonOptions(experimental=True))
    assert calls[0][0] == (value, False)
    assert calls[1][0] == (value, True)
    with pytest.raises(MxcError):
        dev.start_container_json('{"version":"1.0.0","phase":"exec"}')


def test_dev_merged_stdio_preserves_request_text_and_authorization(monkeypatch):
    value = '\n {"version":"1.1.0-alpha","process":{"commandLine":"x"}} \n'
    calls = []
    monkeypatch.setattr(dev, "_spawn", lambda *args, **kwargs: calls.append((args, kwargs)))
    dev.spawn_with_extended_options_json(
        value,
        dev.SpawnExtendedJsonOptions(experimental=True, stdio="merged_pipes"),
    )
    assert calls == [((value, True), {"timeout_ms": None, "stdio": "merged_pipes"})]


@pytest.mark.native
def test_dev_merged_stdio_preserves_native_authorization_precedence():
    value = json.dumps(
        {
            "version": "1.1.0-alpha",
            "containment": "microvm",
            "microvm": {"image": "mcr.microsoft.com/azurelinux/base/core:3.0"},
            "process": {"commandLine": "must-not-run"},
        }
    )
    with pytest.raises(MxcError) as error:
        dev.spawn_with_extended_options_json(
            value,
            dev.SpawnExtendedJsonOptions(stdio="merged_pipes"),
        )
    assert error.value.code == ErrorCode.BACKEND_UNAVAILABLE


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.skipif(os.name != "nt", reason="ProcessContainer-only merged output")
def test_dev_merged_stdio_returns_one_ordered_output_pipe(host_command):
    value = prepare(
        ContainerRequest(
            command=host_command("echo dev-out & echo dev-err 1>&2 & exit /b 8"),
            timeout_ms=10000,
        )
    )
    with dev.spawn_with_extended_options_json(
        value,
        dev.SpawnExtendedJsonOptions(stdio="merged_pipes"),
    ) as process:
        output = process.standard_output
        assert output is not None
        assert process.standard_error is None
        assert [line.strip() for line in output.read().decode().splitlines() if line.strip()] == [
            "dev-out",
            "dev-err",
        ]
        result = process.wait()
        assert result.exit_code == 8 and not result.timed_out


def test_dev_captured_creation_uses_native_completion_without_rewriting(monkeypatch):
    from mxc.v1 import ExecutionResult

    value = ' {"version":"1.1.0-alpha","_comment":{"x":1,"x":2},"process":{"commandLine":"x"}} '
    expected = ExecutionResult("captured", "", 0, False)
    calls = []
    monkeypatch.setattr(dev, "_native_run", lambda *args: (calls.append(args), expected)[1])
    assert dev.run_json(value, JsonOptions(experimental=True)) is expected
    assert calls == [(value, True)]


def test_dev_live_request_inspection_has_no_undocumented_32_mib_transport_limit(monkeypatch):
    value = " " * (32 * 1024 * 1024) + '{"version":"1.0.0","process":{"commandLine":"x"}}'
    calls = []
    monkeypatch.setattr(dev, "_spawn", lambda *args, **kwargs: calls.append(args))
    dev.spawn_json(value)
    assert calls == [(value, False)]


@pytest.mark.native
def test_preparation_preserves_native_accepted_duplicate_comment_members():
    value = (
        ' {"version":"1.1.0-alpha","containment":"processcontainer",'
        '"_comment":{"x":1,"x":2},"process":{"commandLine":"MXC_MUST_NOT_EXECUTE.exe"}} '
    )
    prepared = dev.prepare_policy_json(value, PolicyFailures(format_version=1, results=()))
    assert prepared.request_json == value
    assert parse_prepared_policy_request(serialize_prepared_policy_request(prepared)) == prepared


async def test_dev_native_capture_cancellation_waits_for_native_cleanup(monkeypatch):
    import asyncio
    import threading

    from mxc.v1 import ExecutionResult
    from mxc.v1.dev import aio

    entered, release = threading.Event(), threading.Event()

    def run(*args):
        entered.set()
        assert release.wait(5)
        return ExecutionResult("", "", 0, False)

    monkeypatch.setattr(aio, "_run", run)
    task = asyncio.create_task(aio.run_json('{"version":"1.0.0"}'))
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    await asyncio.sleep(0)
    assert not task.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.native
@pytest.mark.functional
async def test_dev_native_capture_does_not_prevent_launching_a_peer(monkeypatch, host_command):
    import asyncio
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from test_process import busy_command

    import mxc._async as implementation
    from mxc.v1.dev import aio

    entered = threading.Event()
    original = dev._native_run
    value = (
        "\n "
        + prepare(ContainerRequest(command=busy_command(host_command), timeout_ms=5000))
        + " \n"
    )

    def run(request, experimental):
        assert request == value and not experimental
        entered.set()
        return original(request, experimental)

    monkeypatch.setattr(dev, "_native_run", run)
    with ThreadPoolExecutor(max_workers=1) as operations:
        monkeypatch.setattr(implementation, "_IO", operations)
        captured = asyncio.create_task(aio.run_json(value))
        peer = None
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            peer = asyncio.create_task(
                aio.spawn_json(
                    prepare(
                        ContainerRequest(
                            command=host_command("echo dev_capture_peer_ok"), timeout_ms=10000
                        )
                    )
                )
            )
            done, _ = await asyncio.wait({peer}, timeout=1)
            assert done, "Native Dev capture occupied the launch worker"
            async with await peer as process:
                output = process.standard_output
                assert output is not None
                assert b"dev_capture_peer_ok" in await output.read()
                assert (await process.wait()).exit_code == 0
        finally:
            captured.cancel()
            if peer is not None and not peer.done():
                peer.cancel()
            results = await asyncio.gather(
                captured, *([peer] if peer is not None else []), return_exceptions=True
            )
            if peer is not None and not isinstance(results[-1], BaseException):
                await peer.result().close()


@pytest.mark.parametrize("operation", ["stop", "deprovision"])
async def test_dev_teardown_is_independent_of_capture_and_interruption_workers(
    monkeypatch, operation
):
    import asyncio
    import threading
    from concurrent.futures import ThreadPoolExecutor

    import mxc._async as implementation
    from mxc.v1.dev import aio

    occupied, entered, release = (threading.Event() for _ in range(3))
    value = json.dumps({"version": "1.0.0", "phase": operation, "sandboxId": "wslc:pending"})
    expected = '{"result":{"warnings":[]}}'

    def transition(request, options):
        assert request == value
        entered.set()
        assert release.wait(5)
        return expected

    monkeypatch.setattr(aio, "_" + operation, transition)
    with (
        ThreadPoolExecutor(max_workers=1) as operations,
        ThreadPoolExecutor(max_workers=1) as controls,
    ):
        monkeypatch.setattr(implementation, "_IO", operations)
        monkeypatch.setattr(implementation, "_CONTROL", controls)
        blocker = operations.submit(occupied.wait, 5)
        pending = asyncio.create_task(getattr(aio, operation + "_container_json")(value))
        interrupting = None
        try:
            assert await asyncio.to_thread(entered.wait, 1), "Dev teardown queued behind capture"
            interrupting = asyncio.create_task(implementation.control(release.set))
            done, _ = await asyncio.wait({interrupting}, timeout=1)
            assert done, "Dev teardown occupied an interruption worker"
            await interrupting
            assert await pending == expected
        finally:
            occupied.set()
            release.set()
            blocker.result(timeout=5)
            await asyncio.gather(
                pending,
                *([interrupting] if interrupting is not None else []),
                return_exceptions=True,
            )


@pytest.mark.native
@pytest.mark.functional
def test_dev_native_capture_and_separate_empty_preparation(host_command):
    value = (
        "\n "
        + prepare(
            ContainerRequest(
                command=host_command("echo dev_python_ok"),
                timeout_ms=10000,
            )
        )
        + "\n"
    )
    prepared = dev.prepare_policy_json(value, PolicyFailures(format_version=1, results=()))
    assert prepared.request_json == value
    assert not prepared.changes
    result = dev.run_json(value)
    assert result.exit_code == 0
    assert "dev_python_ok" in result.stdout


@pytest.mark.native
def test_dev_does_not_authorize_an_experimental_backend_from_version():
    value = json.dumps(
        {
            "version": "1.1.0-alpha",
            "containment": "microvm",
            "microvm": {"image": "mcr.microsoft.com/azurelinux/base/core:3.0"},
            "process": {"commandLine": "echo x"},
        }
    )
    with pytest.raises(MxcError) as error:
        dev.run_json(value)
    assert error.value.code in (ErrorCode.BACKEND_UNAVAILABLE, ErrorCode.UNSUPPORTED_CONTAINMENT)


async def test_failed_cancelled_dev_provision_preserves_the_response(monkeypatch):
    import asyncio
    import threading

    from mxc.v1.dev import aio
    from mxc.v1.errors import MxcCleanupError

    entered, release = threading.Event(), threading.Event()
    response = '{"result":{"sandboxId":"wslc:retry-cleanup"}}'

    def provision(*args):
        entered.set()
        assert release.wait(5)
        return response

    def deprovision(*args):
        raise OSError("forced Dev cleanup failure")

    monkeypatch.setattr(aio, "_provision", provision)
    monkeypatch.setattr(aio, "_deprovision", deprovision)
    task = asyncio.create_task(
        aio.provision_container_json(
            '{"version":"1.0.0","phase":"provision","containment":"wslc"}',
        )
    )
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError) as error:
        await task
    assert isinstance(error.value.__cause__, MxcCleanupError)
    assert error.value.__cause__.recovery_result == response
