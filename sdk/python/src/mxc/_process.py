"""Owning native process and stream handles with explicit concurrency boundaries."""

import ctypes as C
import io
import logging
import threading
import time
import weakref
from concurrent.futures import Future, ThreadPoolExecutor
from types import TracebackType
from typing import Any, Self

from ._errors import ErrorCode, MxcError
from ._execution import metadata
from ._json import decode, strings
from ._native import _TYPES, SIGNATURES, ErrorDetail, Native, native, text, utf8
from ._types import ExecutionMetadata, ExecutionResult, WaitResult

_STDIO_MODES = {"pipes": 0, "inherit": 1, "merged_pipes": 2}

_TYPES.update(
    {
        "*mut MxcSandbox": C.c_void_p,
        "*mut *mut MxcSandbox": C.POINTER(C.c_void_p),
        "*mut MxcReadStream": C.c_void_p,
        "*mut MxcWriteStream": C.c_void_p,
        "*mut MxcStreamCloser": C.c_void_p,
        "*mut u8": C.c_void_p,
        "*const u8": C.c_void_p,
        "*mut usize": C.POINTER(C.c_size_t),
        "*mut i32": C.POINTER(C.c_int32),
    }
)
SIGNATURES.update(
    {
        "mxc_spawn_json": (
            "i32",
            (
                "*const c_char",
                "i32",
                "*mut *mut MxcSandbox",
                "*mut MxcErrorDetail",
            ),
        ),
        "mxc_spawn_extended_json": (
            "i32",
            (
                "*const c_char",
                "i32",
                "i32",
                "*mut *mut MxcSandbox",
                "*mut MxcErrorDetail",
            ),
        ),
        "mxc_sandbox_take_stdin": ("*mut MxcWriteStream", ("*mut MxcSandbox",)),
        "mxc_sandbox_take_stdout": ("*mut MxcReadStream", ("*mut MxcSandbox",)),
        "mxc_sandbox_take_stderr": ("*mut MxcReadStream", ("*mut MxcSandbox",)),
        "mxc_sandbox_stdout_closer": ("*mut MxcStreamCloser", ("*mut MxcSandbox",)),
        "mxc_sandbox_stderr_closer": ("*mut MxcStreamCloser", ("*mut MxcSandbox",)),
        "mxc_stream_read": ("i32", ("*mut MxcReadStream", "*mut u8", "usize", "*mut usize")),
        "mxc_stream_write": ("i32", ("*mut MxcWriteStream", "*const u8", "usize", "*mut usize")),
        "mxc_stream_flush": ("i32", ("*mut MxcWriteStream",)),
        "mxc_stream_closer_close": ("i32", ("*mut MxcStreamCloser",)),
        "mxc_read_stream_free": ("()", ("*mut MxcReadStream",)),
        "mxc_write_stream_free": ("()", ("*mut MxcWriteStream",)),
        "mxc_stream_closer_free": ("()", ("*mut MxcStreamCloser",)),
        "mxc_sandbox_free": ("()", ("*mut MxcSandbox",)),
        "mxc_sandbox_id": ("u32", ("*mut MxcSandbox",)),
        "mxc_sandbox_kill": ("i32", ("*mut MxcSandbox",)),
        "mxc_sandbox_kill_for_timeout": ("i32", ("*mut MxcSandbox",)),
        "mxc_sandbox_try_wait_with_error": (
            "i32",
            (
                "*mut MxcSandbox",
                "*mut i32",
                "*mut i32",
                "*mut i32",
                "*mut MxcErrorDetail",
            ),
        ),
        "mxc_sandbox_wait_with_error": (
            "i32",
            ("*mut MxcSandbox", "*mut i32", "*mut i32", "*mut MxcErrorDetail"),
        ),
        "mxc_sandbox_output_metadata_json": ("i32", ("*mut MxcSandbox", "*mut *mut c_char")),
        "mxc_sandbox_warnings_json": ("i32", ("*mut MxcSandbox", "*mut *mut c_char")),
    }
)


def check(status: int, operation: str) -> None:
    if status != 0:
        raise MxcError(
            ErrorCode.BACKEND_ERROR,
            f"{operation} failed (status {status})",
            ffi_status=status,
        )


class ReadStream(io.RawIOBase):
    def __init__(self, runtime: Native, handle: int, closer: int | None) -> None:
        super().__init__()
        self._native = runtime
        self._handle = handle
        self._closer = closer
        self._lock = threading.RLock()
        self._close_lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mxc-reader")

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if not isinstance(size, int) or size < -1:
            raise ValueError("size must be -1 or a nonnegative integer")
        with self._lock:
            if self.closed:
                raise ValueError("I/O operation on closed MXC stream")
            if size == 0:
                return b""
            chunks = []
            while True:
                capacity = min(size, 65536) if size >= 0 else 65536
                buffer = C.create_string_buffer(capacity)
                count = C.c_size_t()
                check(
                    self._native.function("mxc_stream_read")(
                        self._handle,
                        buffer,
                        capacity,
                        C.byref(count),
                    ),
                    "read",
                )
                if count.value > capacity:
                    raise MxcError(ErrorCode.BACKEND_ERROR, "Native read exceeded its buffer")
                if count.value:
                    chunks.append(buffer.raw[: count.value])
                if not count.value or size >= 0:
                    return b"".join(chunks)

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        if view.readonly:
            raise TypeError("readinto requires a writable buffer")
        value = self.read(len(view))
        view[: len(value)] = value
        return len(value)

    def close(self) -> None:
        # A closer is independent of the reader: fire it before waiting on a blocked read.
        with self._close_lock:
            if self.closed:
                return
            if self._closer:
                check(
                    self._native.function("mxc_stream_closer_close")(self._closer), "close reader"
                )
            with self._lock:
                self._native.function("mxc_read_stream_free")(self._handle)
                if self._closer:
                    self._native.function("mxc_stream_closer_free")(self._closer)
                self._handle = 0
                self._closer = None
                super().close()
            self._executor.shutdown(wait=False)


class WriteStream(io.RawIOBase):
    def __init__(self, runtime: Native, handle: int) -> None:
        super().__init__()
        self._native = runtime
        self._handle = handle
        self._lock = threading.RLock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mxc-writer")
        self._close_submit_lock = threading.Lock()
        self._close_future: Future[None] | None = None

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        value = memoryview(data).tobytes()
        with self._lock:
            if self.closed:
                raise ValueError("I/O operation on closed MXC stream")
            if not value:
                return 0
            count = C.c_size_t()
            check(
                self._native.function("mxc_stream_write")(
                    self._handle,
                    value,
                    len(value),
                    C.byref(count),
                ),
                "write",
            )
            if count.value > len(value):
                raise MxcError(ErrorCode.BACKEND_ERROR, "Native write exceeded its buffer")
            return count.value

    def flush(self) -> None:
        with self._lock:
            if self.closed:
                raise ValueError("I/O operation on closed MXC stream")
            check(self._native.function("mxc_stream_flush")(self._handle), "flush")

    def close(self) -> None:
        try:
            with self._lock:
                if self.closed:
                    return
                try:
                    super().close()
                finally:
                    self._native.function("mxc_write_stream_free")(self._handle)
                    self._handle = 0
        finally:
            self._executor.shutdown(wait=False)


def _free(runtime: Native, handle: int, lock: Any) -> None:
    with lock:
        runtime.function("mxc_sandbox_free")(handle)


def _expire(reference: weakref.ReferenceType["MxcProcess"]) -> None:
    process = reference()
    if process is not None:
        try:
            process.try_wait()
        except Exception as error:
            process._timer_error = error
            logging.getLogger("mxc").exception("MXC timeout enforcement failed")


class MxcProcess:
    def __init__(self, runtime: Native, handle: int, timeout_ms: int | None = None) -> None:
        self._native = runtime
        self._handle = handle
        self._lock = threading.RLock()
        self._close_lock = threading.Lock()
        self._closed = False
        self._finalizer = weakref.finalize(self, _free, runtime, handle, self._lock)
        self._result: WaitResult | None = None
        self._stdin: WriteStream | None = None
        self._stdout: ReadStream | None = None
        self._stderr: ReadStream | None = None
        self._stdin_taken = False
        self._stdout_taken = False
        self._stderr_taken = False
        self._drainers: list[threading.Thread] = []
        self._drain_errors: list[BaseException] = []
        self._waiting = False
        self._timer_error: Exception | None = None
        self._deadline = time.monotonic() + timeout_ms / 1000 if timeout_ms else None
        self._timer: threading.Timer | None = None
        try:
            stdin = runtime.function("mxc_sandbox_take_stdin")(handle)
            if stdin:
                self._stdin = WriteStream(runtime, stdin)
            for name in ("stdout", "stderr"):
                pointer = runtime.function(f"mxc_sandbox_take_{name}")(handle)
                if pointer:
                    closer = runtime.function(f"mxc_sandbox_{name}_closer")(handle)
                    setattr(self, f"_{name}", ReadStream(runtime, pointer, closer))
            if self._deadline is not None:
                self._timer = threading.Timer(
                    max(0, self._deadline - time.monotonic()),
                    _expire,
                    (weakref.ref(self),),
                )
                self._timer.daemon = True
                self._timer.start()
        except BaseException:
            self.close()
            raise

    def _live(self) -> int:
        if not self._handle:
            raise ValueError("MXC process is closed")
        return self._handle

    @property
    def id(self) -> int:
        with self._lock:
            return int(self._native.function("mxc_sandbox_id")(self._live()))

    @property
    def standard_input(self) -> WriteStream | None:
        with self._lock:
            self._live()
            self._stdin_taken = True
            return self._stdin

    @property
    def standard_output(self) -> ReadStream | None:
        with self._lock:
            self._live()
            self._stdout_taken = True
            return self._stdout

    @property
    def standard_error(self) -> ReadStream | None:
        with self._lock:
            self._live()
            self._stderr_taken = True
            return self._stderr

    def _json(self, name: str) -> object:
        with self._lock:
            pointer = C.c_void_p()
            try:
                check(self._native.function(name)(self._live(), C.byref(pointer)), name)
                value = text(pointer.value)
                return decode(value) if value is not None else None
            finally:
                self._native.function("mxc_string_free")(pointer.value)

    @property
    def warnings(self) -> tuple[str, ...]:
        value = self._json("mxc_sandbox_warnings_json")
        return strings(value, "warnings") if value is not None else ()

    @property
    def output_metadata(self) -> ExecutionMetadata | None:
        return metadata(self._json("mxc_sandbox_output_metadata_json"))

    def try_wait(self) -> WaitResult | None:
        with self._lock:
            self._live()
            if self._timer_error is not None:
                raise self._timer_error
            if self._result is not None:
                return self._result
            exit_code, running, timed_out = C.c_int32(), C.c_int32(), C.c_int32()
            detail = ErrorDetail()
            try:
                status = self._native.function("mxc_sandbox_try_wait_with_error")(
                    self._handle,
                    C.byref(exit_code),
                    C.byref(running),
                    C.byref(timed_out),
                    C.byref(detail),
                )
                if status != 0:
                    raise self._native.error(status, detail)
                if running.value:
                    if self._deadline is not None and time.monotonic() >= self._deadline:
                        check(
                            self._native.function("mxc_sandbox_kill_for_timeout")(
                                self._handle,
                            ),
                            "terminate timed-out workload",
                        )
                        self._deadline = None
                    return None
                # Polling observes exit; wait performs backend cleanup and finalizes metadata.
                status = self._native.function("mxc_sandbox_wait_with_error")(
                    self._handle,
                    C.byref(exit_code),
                    C.byref(timed_out),
                    C.byref(detail),
                )
                if status != 0:
                    raise self._native.error(status, detail)
                self._result = WaitResult(exit_code.value, bool(timed_out.value))
                if self._timer is not None:
                    self._timer.cancel()
                return self._result
            finally:
                self._native.function("mxc_error_detail_free")(C.byref(detail))

    def _prepare_wait(self) -> None:
        with self._lock:
            self._live()
            if self._waiting:
                return
            self._waiting = True
            if not self._stdin_taken and self._stdin is not None:
                self._stdin.close()
            for taken, stream in (
                (self._stdout_taken, self._stdout),
                (self._stderr_taken, self._stderr),
            ):
                if not taken and stream is not None:
                    thread = threading.Thread(target=self._discard, args=(stream,), daemon=True)
                    self._drainers.append(thread)
                    thread.start()

    def _discard(self, stream: ReadStream) -> None:
        try:
            while stream.read(65536):
                pass
        except BaseException as error:
            self._drain_errors.append(error)

    def wait(self) -> WaitResult:
        self._prepare_wait()
        while True:
            if self._drain_errors:
                raise self._drain_errors[0]
            result = self.try_wait()
            if result is not None:
                return result
            time.sleep(0.01)

    def kill(self) -> None:
        with self._lock:
            check(self._native.function("mxc_sandbox_kill")(self._live()), "kill")

    def _release_handle(self) -> None:
        with self._lock:
            if self._handle:
                if self._timer is not None:
                    self._timer.cancel()
                self._finalizer()
                self._handle = 0

    def close(self) -> None:
        with self._close_lock:
            with self._lock:
                if self._closed:
                    return
                self._closed = True
                self._release_handle()
            errors: list[BaseException] = []
            for stream in (self._stdin, self._stdout, self._stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except BaseException as error:
                        errors.append(error)
            for thread in self._drainers:
                thread.join()
            errors.extend(self._drain_errors)
            if errors:
                raise BaseExceptionGroup("MXC stream cleanup failed", errors)

    def __enter__(self) -> Self:
        self._live()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            self.close()
        except BaseException as cleanup:
            if exc is not None:
                raise BaseExceptionGroup(
                    "MXC operation and cleanup failed", [exc, cleanup]
                ) from None
            raise


def spawn_json(
    request_json: str,
    experimental: bool = False,
    *,
    timeout_ms: int | None = None,
    stdio: str = "pipes",
    symbol: str | None = None,
    arguments: tuple[object, ...] | None = None,
    process_type: type[MxcProcess] = MxcProcess,
) -> MxcProcess:
    runtime = native()
    handle, detail = C.c_void_p(), ErrorDetail()
    try:
        if arguments is not None:
            assert symbol is not None
            args = (*arguments, C.byref(handle), C.byref(detail))
        else:
            args = (utf8(request_json), int(experimental))
            if stdio not in _STDIO_MODES:
                raise MxcError(ErrorCode.MALFORMED_REQUEST, "Unknown stdio mode")
            mode = _STDIO_MODES[stdio]
            if mode != 0:
                symbol = "mxc_spawn_extended_json"
                args += (mode,)
            else:
                symbol = symbol or "mxc_spawn_json"
            args += (C.byref(handle), C.byref(detail))
        status = runtime.function(symbol)(*args)
        if status != 0:
            if handle.value:
                runtime.function("mxc_sandbox_free")(handle.value)
            raise runtime.error(status, detail)
        if not handle.value:
            raise MxcError(ErrorCode.BACKEND_ERROR, "Native spawn returned a null success handle")
        return process_type(runtime, handle.value, timeout_ms)
    finally:
        runtime.function("mxc_error_detail_free")(C.byref(detail))


def capture(process: MxcProcess) -> ExecutionResult:
    streams = (process.standard_output, process.standard_error)
    chunks: tuple[list[bytes], list[bytes]] = ([], [])
    failures: list[BaseException] = []

    def collect(index: int, stream: ReadStream | None) -> None:
        try:
            if stream is not None:
                while value := stream.read(65536):
                    chunks[index].append(value)
        except BaseException as error:
            failures.append(error)

    readers = [
        threading.Thread(target=collect, args=(index, stream), daemon=True)
        for index, stream in enumerate(streams)
    ]
    for reader in readers:
        reader.start()
    try:
        while True:
            if failures:
                raise failures[0]
            result = process.try_wait()
            if result is not None:
                break
            if process._stdin is not None and not process._stdin_taken:
                process._stdin.close()
            time.sleep(0.01)
        if result.timed_out:
            for stream in streams:
                if stream is not None:
                    stream.close()
        warnings, output_metadata = process.warnings, process.output_metadata
        # Some backends keep original output endpoints until the process owner is released.
        process._release_handle()
        while any(reader.is_alive() for reader in readers):
            if failures:
                raise failures[0]
            for reader in readers:
                reader.join(0.01)
        if failures:
            raise failures[0]
        return ExecutionResult(
            b"".join(chunks[0]).decode("utf-8", errors="replace"),
            b"".join(chunks[1]).decode("utf-8", errors="replace"),
            result.exit_code,
            result.timed_out,
            warnings,
            output_metadata,
        )
    except BaseException as error:
        process.__exit__(type(error), error, None)
        raise
    finally:
        for reader in readers:
            reader.join()
