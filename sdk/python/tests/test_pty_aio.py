import asyncio
import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from mxc.v1 import ContainerRequest, aio


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.skipif(os.name == "nt", reason="Default Windows ProcessContainer has no native PTY")
async def test_async_terminal_input_and_resize_are_independent_of_operation_workers(
    monkeypatch,
    host_command,
):
    import mxc._async as implementation

    release = threading.Event()
    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(implementation, "_IO", executor)
        async with await aio.spawn_with_pty(
            ContainerRequest(
                command="read line; stty size; printf 'async_pty=%s\\n' \"$line\"",
                timeout_ms=10000,
            )
        ) as process:
            source, output = process.standard_input, process.standard_output
            assert source is not None and output is not None
            reading = asyncio.create_task(output.read())
            occupied = executor.submit(release.wait, 10)
            try:
                await asyncio.wait_for(process.resize(32, 90), 2)
                assert await source.write(b"hello_async\n") == len(b"hello_async\n")
                value = await asyncio.wait_for(reading, 5)
                assert b"32 90" in value and b"async_pty=hello_async" in value
                assert (await process.wait()).exit_code == 0
            finally:
                release.set()
                occupied.result(timeout=5)
                if not reading.done():
                    reading.cancel()
                await asyncio.gather(reading, return_exceptions=True)
