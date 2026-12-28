import asyncio
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_process import busy_command

from mxc._async import owned_call
from mxc.v1 import ContainerRequest, aio


async def test_cancellation_during_launch_reclaims_returned_owner():
    entered, release = threading.Event(), threading.Event()
    freed = []
    owner = object()

    def launch():
        entered.set()
        assert release.wait(5)
        return owner

    task = asyncio.create_task(owned_call(launch, freed.append))
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert freed == [owner]


async def test_worker_callbacks_retain_the_callers_python_context():
    from contextvars import ContextVar

    from mxc._async import control

    marker = ContextVar("mxc_test_caller", default="missing")
    token = marker.set("caller")
    try:
        assert await owned_call(marker.get, lambda _: None) == "caller"
        assert await control(marker.get) == "caller"
    finally:
        marker.reset(token)


async def test_failed_cancelled_rollback_preserves_the_completed_resource():
    from mxc.v1.errors import MxcCleanupError

    entered, release = threading.Event(), threading.Event()
    owner = object()

    def launch():
        entered.set()
        assert release.wait(5)
        return owner

    def rollback(value):
        raise OSError("forced cleanup failure")

    task = asyncio.create_task(owned_call(launch, rollback))
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError) as error:
        await task
    failure = error.value.__cause__
    assert isinstance(failure, MxcCleanupError)
    assert failure.recovery_result is owner
    assert isinstance(failure.__cause__, OSError)


async def test_cancelled_read_can_interrupt_a_saturated_sdk_executor(monkeypatch):
    import mxc._async as implementation

    entered, release = threading.Event(), threading.Event()

    class Reader:
        def read(self, size):
            entered.set()
            assert release.wait(5)
            return b""

        def close(self):
            release.set()

    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(implementation, "_IO", executor)
        reader = Reader()
        reader._executor = executor
        stream = implementation.AsyncReadStream(reader)
        task = asyncio.create_task(stream.read())
        assert await asyncio.to_thread(entered.wait, 5)
        started = time.monotonic()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert time.monotonic() - started < 2
        assert release.is_set()


async def test_process_wait_progresses_while_operation_workers_are_occupied(monkeypatch):
    import mxc._async as implementation
    from mxc.v1 import WaitResult

    release = threading.Event()

    class Process:
        _drain_errors = []

        def _prepare_wait(self):
            pass

        def try_wait(self):
            return WaitResult(0, False)

    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(implementation, "_IO", executor)
        occupied = executor.submit(release.wait, 10)
        try:
            process = implementation.AsyncMxcProcess(Process())
            assert (await asyncio.wait_for(process.wait(), 2)).exit_code == 0
        finally:
            release.set()
            occupied.result(timeout=5)


@pytest.mark.native
@pytest.mark.functional
async def test_async_duplex_streams_progress_with_a_single_operation_worker(
    monkeypatch, stdin_request
):
    import mxc._async as implementation

    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(implementation, "_IO", executor)
        async with await aio.spawn(stdin_request) as process:
            source, output = process.standard_input, process.standard_output
            assert source is not None and output is not None
            reading = asyncio.create_task(output.read())
            await asyncio.sleep(0.05)
            assert await asyncio.wait_for(source.write(b"async_duplex_ok\n"), 2) > 0
            await source.close()
            assert b"async_duplex_ok" in await asyncio.wait_for(reading, 5)
            assert (await process.wait()).exit_code == 0


async def test_cancelled_provision_deprovisions_the_returned_identity(monkeypatch):
    from mxc.v1 import ContainerId, ProvisionResult, WslcProvisionRequest, lifecycle

    entered, release = threading.Event(), threading.Event()
    identities = []
    identity = ContainerId("wslc:cancelled-provision")

    def provision(*args):
        entered.set()
        assert release.wait(5)
        return ProvisionResult(identity)

    monkeypatch.setattr(lifecycle, "provision_container", provision)
    monkeypatch.setattr(lifecycle, "deprovision_container", identities.append)
    task = asyncio.create_task(aio.provision_container(WslcProvisionRequest()))
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert identities == [identity]


@pytest.mark.parametrize("operation", ["stop_container", "deprovision_container"])
async def test_blocked_lifecycle_transitions_leave_process_interruption_available(
    monkeypatch, operation
):
    import mxc._async as implementation
    from mxc.v1 import ContainerId, LifecycleResult, lifecycle

    entered, release = threading.Event(), threading.Event()

    def transition(*args):
        entered.set()
        assert release.wait(5)
        return LifecycleResult()

    class Process:
        def kill(self):
            release.set()

    monkeypatch.setattr(lifecycle, operation, transition)
    with ThreadPoolExecutor(max_workers=1) as controls:
        monkeypatch.setattr(implementation, "_CONTROL", controls)
        pending = asyncio.create_task(
            getattr(aio, operation)(ContainerId("wslc:blocked-transition"))
        )
        interrupting = None
        try:
            assert await asyncio.to_thread(entered.wait, 2)
            interrupting = asyncio.create_task(aio.AsyncMxcProcess(Process()).kill())
            done, _ = await asyncio.wait({interrupting}, timeout=1)
            assert done, "Lifecycle transition occupied the interruption worker"
            await interrupting
            assert isinstance(await pending, LifecycleResult)
        finally:
            release.set()
            await asyncio.gather(
                pending,
                *([interrupting] if interrupting is not None else []),
                return_exceptions=True,
            )


async def test_provision_rollback_leaves_process_interruption_available(monkeypatch):
    import mxc._async as implementation
    from mxc.v1 import ContainerId, ProvisionResult, WslcProvisionRequest, lifecycle

    entered, complete, rolling_back, release = (threading.Event() for _ in range(4))
    identity = ContainerId("wslc:cancelled-provision")

    def provision(*args):
        entered.set()
        assert complete.wait(5)
        return ProvisionResult(identity)

    def deprovision(value):
        assert value == identity
        rolling_back.set()
        assert release.wait(5)

    monkeypatch.setattr(lifecycle, "provision_container", provision)
    monkeypatch.setattr(lifecycle, "deprovision_container", deprovision)
    with ThreadPoolExecutor(max_workers=1) as controls:
        monkeypatch.setattr(implementation, "_CONTROL", controls)
        pending = asyncio.create_task(aio.provision_container(WslcProvisionRequest()))
        interrupting = None
        try:
            assert await asyncio.to_thread(entered.wait, 2)
            pending.cancel()
            complete.set()
            assert await asyncio.to_thread(rolling_back.wait, 2)
            interrupting = asyncio.create_task(implementation.control(release.set))
            done, _ = await asyncio.wait({interrupting}, timeout=1)
            assert done, "Provision rollback occupied the interruption worker"
            await interrupting
            with pytest.raises(asyncio.CancelledError):
                await pending
        finally:
            complete.set()
            release.set()
            await asyncio.gather(
                pending,
                *([interrupting] if interrupting is not None else []),
                return_exceptions=True,
            )


async def test_lifecycle_cleanup_progresses_with_occupied_operation_workers(monkeypatch):
    import mxc._async as implementation
    from mxc.v1 import ContainerId, LifecycleResult, lifecycle

    identity = ContainerId("wslc:cleanup")
    released = threading.Event()
    calls = []
    monkeypatch.setattr(
        lifecycle,
        "stop_container",
        lambda value, options: (calls.append(("stop", value)), LifecycleResult())[1],
    )
    monkeypatch.setattr(
        lifecycle,
        "deprovision_container",
        lambda value, options: (calls.append(("deprovision", value)), LifecycleResult())[1],
    )
    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(implementation, "_IO", executor)
        occupied = executor.submit(released.wait, 10)
        try:
            await asyncio.wait_for(aio.stop_container(identity), 2)
            await asyncio.wait_for(aio.deprovision_container(identity), 2)
        finally:
            released.set()
            occupied.result(timeout=5)
    assert calls == [("stop", identity), ("deprovision", identity)]


async def test_failed_cancelled_provision_retains_identity_for_recovery(monkeypatch):
    from mxc.v1 import ContainerId, ProvisionResult, WslcProvisionRequest, lifecycle
    from mxc.v1.errors import MxcCleanupError

    entered, release = threading.Event(), threading.Event()
    identity = ContainerId("wslc:retry-cleanup")

    def provision(*args):
        entered.set()
        assert release.wait(5)
        return ProvisionResult(identity)

    def deprovision(value):
        raise OSError("forced deprovision failure")

    monkeypatch.setattr(lifecycle, "provision_container", provision)
    monkeypatch.setattr(lifecycle, "deprovision_container", deprovision)
    task = asyncio.create_task(aio.provision_container(WslcProvisionRequest()))
    assert await asyncio.to_thread(entered.wait, 5)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError) as error:
        await task
    failure = error.value.__cause__
    assert isinstance(failure, MxcCleanupError)
    assert failure.recovery_result.container_id == identity


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.parametrize("cancel_operation", ["write", "close"])
async def test_blocked_stdin_closes_do_not_prevent_cancellation(
    monkeypatch, host_command, cancel_operation
):
    import mxc._async as implementation

    with ThreadPoolExecutor(max_workers=1) as controls:
        monkeypatch.setattr(implementation, "_CONTROL", controls)
        async with await aio.spawn(
            ContainerRequest(command=busy_command(host_command), timeout_ms=0)
        ) as process:
            source = process.standard_input
            assert source is not None
            writing = asyncio.create_task(source.write(b"x" * (8 * 1024 * 1024)))
            closes = []
            completed = False
            try:
                await asyncio.sleep(0.1)
                assert not writing.done()
                closes = [asyncio.create_task(source.close()) for _ in range(2)]
                await asyncio.sleep(0.05)
                cancelled = writing if cancel_operation == "write" else closes[0]
                cancelled.cancel()
                done, _ = await asyncio.wait({cancelled}, timeout=2)
                completed = bool(done)
                assert completed, "Stdin closure blocked the interruption worker"
                with pytest.raises(asyncio.CancelledError):
                    await cancelled
            finally:
                if not completed:
                    await asyncio.to_thread(process._process.kill)
                await asyncio.gather(writing, *closes, return_exceptions=True)
            await source.close()


@pytest.mark.native
@pytest.mark.functional
async def test_long_capture_does_not_prevent_launching_a_peer(monkeypatch, host_command):
    import mxc._async as implementation

    entered = threading.Event()
    original = implementation.capture

    def capture(process):
        entered.set()
        return original(process)

    monkeypatch.setattr(implementation, "capture", capture)
    with ThreadPoolExecutor(max_workers=1) as operations:
        monkeypatch.setattr(implementation, "_IO", operations)
        captured = asyncio.create_task(
            aio.run(ContainerRequest(command=busy_command(host_command), timeout_ms=0))
        )
        peer = None
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            peer = asyncio.create_task(
                aio.spawn(
                    ContainerRequest(command=host_command("echo capture_peer_ok"), timeout_ms=10000)
                )
            )
            done, _ = await asyncio.wait({peer}, timeout=2)
            assert done, "Captured execution occupied the launch worker"
            async with await peer as process:
                output = process.standard_output
                assert output is not None
                assert b"capture_peer_ok" in await output.read()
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


@pytest.mark.native
@pytest.mark.functional
async def test_async_capture_and_cancelled_wait_ownership(host_command):
    result = await aio.run(
        ContainerRequest(command=host_command("echo async_ok"), timeout_ms=10000)
    )
    assert result.exit_code == 0
    assert "async_ok" in result.stdout
    async with await aio.spawn(
        ContainerRequest(
            command=busy_command(host_command),
            timeout_ms=15000,
        )
    ) as process:
        waiter = asyncio.create_task(process.wait())
        await asyncio.sleep(0.1)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert await process.try_wait() is None
        await process.kill()
        assert not (await process.wait()).timed_out


@pytest.mark.native
@pytest.mark.functional
async def test_async_capture_cancellation_does_not_block_loop_or_leak(host_command):
    task = asyncio.create_task(
        aio.run(
            ContainerRequest(
                command=busy_command(host_command),
                timeout_ms=15000,
            )
        )
    )
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 10)
    result = await aio.run(
        ContainerRequest(command=host_command("echo after_cancel"), timeout_ms=10000)
    )
    assert "after_cancel" in result.stdout


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.skipif(os.name != "nt", reason="ProcessContainer-only merged output")
async def test_async_merged_pipes_return_combined_output(host_command):
    from mxc.v1 import SpawnExtendedOptions

    async with await aio.spawn_with_extended_options(
        ContainerRequest(
            command=host_command("echo async-out & echo async-err 1>&2 & exit /b 9"),
            timeout_ms=10000,
        ),
        SpawnExtendedOptions(stdio="merged_pipes"),
    ) as process:
        output = process.standard_output
        assert output is not None
        assert process.standard_error is None
        value = await output.read()
        assert [line.strip() for line in value.decode().splitlines() if line.strip()] == [
            "async-out",
            "async-err",
        ]
        result = await process.wait()
        assert result.exit_code == 9 and not result.timed_out
