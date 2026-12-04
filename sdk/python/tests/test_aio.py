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
    monkeypatch, host_command
):
    import os

    import mxc._async as implementation

    command = host_command("findstr .") if os.name == "nt" else "cat"
    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(implementation, "_IO", executor)
        async with await aio.spawn(ContainerRequest(command=command, timeout_ms=10000)) as process:
            source, output = process.standard_input, process.standard_output
            assert source is not None and output is not None
            reading = asyncio.create_task(output.read())
            await asyncio.sleep(0.05)
            assert await asyncio.wait_for(source.write(b"async_duplex_ok\n"), 2) > 0
            await source.close()
            assert b"async_duplex_ok" in await asyncio.wait_for(reading, 5)
            assert (await process.wait()).exit_code == 0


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
