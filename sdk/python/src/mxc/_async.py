import asyncio
import contextvars
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from types import TracebackType
from typing import Self

from ._errors import MxcCleanupError
from ._process import MxcProcess, ReadStream, WriteStream, capture
from ._pty import MxcPtyProcess
from ._types import ExecutionMetadata, ExecutionResult, WaitResult

_IO = ThreadPoolExecutor(thread_name_prefix="mxc-io")
_CONTROL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mxc-control")
_LIFECYCLE = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mxc-lifecycle")


def submit[T](executor: ThreadPoolExecutor, operation: Callable[[], T]) -> Future[T]:
    context = contextvars.copy_context()
    return executor.submit(context.run, operation)


async def finish[T](task: asyncio.Future[T]) -> T:
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
    return task.result()


async def control[T](operation: Callable[[], T]) -> T:
    # Process control must not queue behind the blocked I/O it needs to interrupt.
    task = asyncio.wrap_future(submit(_CONTROL, operation))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError as cancelled:
        try:
            await finish(task)
        except BaseException as error:
            raise cancelled from error
        raise


async def owned_call[T](
    operation: Callable[[], T],
    rollback: Callable[[T], object],
    *,
    executor: ThreadPoolExecutor | None = None,
    rollback_executor: ThreadPoolExecutor | None = None,
) -> T:
    work = submit(_IO if executor is None else executor, operation)
    task = asyncio.wrap_future(work)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError as cancelled:
        if work.cancel():
            raise
        try:
            result = await finish(task)
        except BaseException as error:
            raise cancelled from error
        cleanup = asyncio.wrap_future(
            submit(
                _CONTROL if rollback_executor is None else rollback_executor,
                lambda: rollback(result),
            )
        )
        try:
            await finish(cleanup)
        except BaseException as error:
            failure = MxcCleanupError(result)
            failure.__cause__ = error
            raise cancelled from failure
        raise


async def lifecycle_call[T](operation: Callable[[], T], rollback: Callable[[T], object]) -> T:
    return await owned_call(
        operation,
        rollback,
        executor=_LIFECYCLE,
        rollback_executor=_LIFECYCLE,
    )


async def capture_call(operation: Callable[[], ExecutionResult]) -> ExecutionResult:
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mxc-capture")
    try:
        return await owned_call(operation, lambda _: None, executor=executor)
    finally:
        executor.shutdown(wait=False)


class AsyncReadStream:
    def __init__(self, stream: ReadStream) -> None:
        self._stream = stream

    async def read(self, size: int = -1) -> bytes:
        work = submit(self._stream._executor, lambda: self._stream.read(size))
        task = asyncio.wrap_future(work)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError as cancelled:
            if work.cancel():
                raise
            try:
                await control(self._stream.close)
                await finish(task)
            except BaseException as error:
                raise cancelled from error
            raise

    async def close(self) -> None:
        await control(self._stream.close)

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

    async def _invoke[T](self, operation: Callable[[], T]) -> T:
        work = submit(self._stream._executor, operation)
        task = asyncio.wrap_future(work)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError as cancelled:
            if work.cancel():
                raise
            try:
                await control(self._owner.kill)
                await finish(task)
            except BaseException as error:
                raise cancelled from error
            raise

    async def write(self, data: bytes) -> int:
        return await self._invoke(lambda: self._stream.write(data))

    async def flush(self) -> None:
        await self._invoke(self._stream.flush)

    async def close(self) -> None:
        with self._stream._close_submit_lock:
            work = self._stream._close_future
            if work is None:
                try:
                    work = submit(self._stream._executor, self._stream.close)
                except RuntimeError:
                    if not self._stream.closed:
                        raise
                    return
                self._stream._close_future = work
        task = asyncio.wrap_future(work)
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as cancelled:
            try:
                await finish(asyncio.create_task(control(self._owner.kill)))
                await finish(task)
            except BaseException as error:
                raise cancelled from error
            raise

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
        return await control(lambda: self._process.warnings)

    async def get_output_metadata(self) -> ExecutionMetadata | None:
        return await control(lambda: self._process.output_metadata)

    async def try_wait(self) -> WaitResult | None:
        return await control(self._process.try_wait)

    async def wait(self) -> WaitResult:
        await control(self._process._prepare_wait)
        while True:
            if self._process._drain_errors:
                raise self._process._drain_errors[0]
            result = await self.try_wait()
            if result is not None:
                return result
            await asyncio.sleep(0.01)

    async def kill(self) -> None:
        await control(self._process.kill)

    async def close(self) -> None:
        await control(self._process.close)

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


class AsyncMxcPtyProcess(AsyncMxcProcess):
    def __init__(self, process: MxcPtyProcess) -> None:
        super().__init__(process)
        self._pty = process

    async def resize(self, rows: int, columns: int) -> None:
        await control(lambda: self._pty.resize(rows, columns))


async def capture_async(process: MxcProcess) -> ExecutionResult:
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mxc-capture")
    try:
        work = submit(executor, lambda: capture(process))
        task = asyncio.wrap_future(work)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError as cancelled:
            try:
                await finish(asyncio.create_task(control(process.close)))
                if not work.cancel():
                    await finish(task)
            except BaseException as error:
                raise cancelled from error
            raise
    finally:
        try:
            await control(process.close)
        finally:
            executor.shutdown(wait=False)
