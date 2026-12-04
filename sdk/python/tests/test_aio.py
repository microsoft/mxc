import asyncio
import threading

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
