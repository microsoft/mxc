import asyncio
from collections.abc import Callable
from types import TracebackType
from typing import Self

from ._process import MxcProcess, ReadStream, WriteStream, capture
from ._types import ExecutionMetadata, ExecutionResult, WaitResult


async def finish[T](task: asyncio.Task[T]) -> T:
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
    return task.result()


async def owned_call[T](operation: Callable[[], T], rollback: Callable[[T], None]) -> T:
    task = asyncio.create_task(asyncio.to_thread(operation))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError as cancelled:
        try:
            result = await finish(task)
            cleanup = asyncio.create_task(asyncio.to_thread(rollback, result))
            await finish(cleanup)
        except BaseException as error:
            raise cancelled from error
        raise


class AsyncReadStream:
    def __init__(self, stream: ReadStream) -> None:
        self._stream = stream

    async def read(self, size: int = -1) -> bytes:
        task = asyncio.create_task(asyncio.to_thread(self._stream.read, size))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await owned_call(self._stream.close, lambda _: None)
            await finish(task)
            raise

    async def close(self) -> None:
        await owned_call(self._stream.close, lambda _: None)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()


class AsyncWriteStream:
    def __init__(self, stream: WriteStream, owner: MxcProcess) -> None:
        self._stream = stream
        self._owner = owner

    async def write(self, data: bytes) -> int:
        task = asyncio.create_task(asyncio.to_thread(self._stream.write, data))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            # There is no independent native writer closer. Termination releases a blocked write.
            await owned_call(self._owner.kill, lambda _: None)
            try:
                await finish(task)
            except Exception:
                # The broken write remains available as the cancellation's cause.
                raise asyncio.CancelledError from task.exception()
            raise

    async def flush(self) -> None:
        await owned_call(self._stream.flush, lambda _: None)

    async def close(self) -> None:
        await owned_call(self._stream.close, lambda _: None)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()


class AsyncMxcProcess:
    def __init__(self, process: MxcProcess) -> None:
        self._process = process

    @property
    def standard_input(self) -> AsyncWriteStream | None:
        stream = self._process.standard_input
        return AsyncWriteStream(stream, self._process) if stream is not None else None

    @property
    def standard_output(self) -> AsyncReadStream | None:
        stream = self._process.standard_output
        return AsyncReadStream(stream) if stream is not None else None

    @property
    def standard_error(self) -> AsyncReadStream | None:
        stream = self._process.standard_error
        return AsyncReadStream(stream) if stream is not None else None

    async def get_warnings(self) -> tuple[str, ...]:
        return await asyncio.to_thread(lambda: self._process.warnings)

    async def get_output_metadata(self) -> ExecutionMetadata | None:
        return await asyncio.to_thread(lambda: self._process.output_metadata)

    async def try_wait(self) -> WaitResult | None:
        return await asyncio.to_thread(self._process.try_wait)

    async def wait(self) -> WaitResult:
        await asyncio.to_thread(self._process._prepare_wait)
        while True:
            if self._process._drain_errors:
                raise self._process._drain_errors[0]
            result = await self.try_wait()
            if result is not None:
                return result
            await asyncio.sleep(0.01)

    async def kill(self) -> None:
        await owned_call(self._process.kill, lambda _: None)

    async def close(self) -> None:
        await owned_call(self._process.close, lambda _: None)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            await self.close()
        except BaseException as cleanup:
            if exc is not None:
                raise BaseExceptionGroup(
                    "MXC operation and cleanup failed", [exc, cleanup]
                ) from None
            raise


async def capture_async(process: MxcProcess) -> ExecutionResult:
    task = asyncio.create_task(asyncio.to_thread(capture, process))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError as cancelled:
        cleanup = asyncio.create_task(asyncio.to_thread(process.close))
        try:
            await finish(cleanup)
            await finish(task)
        except BaseException as error:
            raise cancelled from error
        raise
    finally:
        await owned_call(process.close, lambda _: None)
