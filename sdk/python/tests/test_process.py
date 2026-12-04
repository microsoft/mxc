import ctypes
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from mxc._process import ReadStream, capture
from mxc.v1 import (
    ContainerRequest,
    ErrorCode,
    Lxc,
    MxcError,
    SpawnExtendedOptions,
    run,
    spawn,
    spawn_with_extended_options,
)


def busy_command(host_command):
    return host_command("for /L %n in (1,0,2) do @rem busy") if os.name == "nt" else "sleep 30"


@pytest.mark.native
@pytest.mark.functional
def test_streaming_stdin_and_eof(stdin_request):
    with spawn(stdin_request) as process:
        source, output = process.standard_input, process.standard_output
        assert source is not None and output is not None
        value = b"python_stdin_roundtrip\n"
        offset = 0
        while offset < len(value):
            written = source.write(value[offset:])
            assert written > 0
            offset += written
        source.close()
        assert b"python_stdin_roundtrip" in output.read()
        assert process.wait().exit_code == 0
    process.close()


@pytest.mark.native
@pytest.mark.functional
def test_capture_drains_both_large_outputs(host_command):
    if os.name == "nt":
        command = host_command(
            "(for /L %n in (1,1,5000) do @echo output_line) & "
            "(for /L %n in (1,1,5000) do @echo error_line 1>&2)"
        )
    else:
        command = "for n in $(seq 1 5000); do echo output_line; echo error_line >&2; done"
    result = run(ContainerRequest(command=command, timeout_ms=20000))
    assert result.exit_code == 0
    assert result.stdout.count("output_line") == 5000
    assert result.stderr.count("error_line") == 5000
    with spawn(ContainerRequest(command=command, timeout_ms=20000)) as process:
        assert process.wait().exit_code == 0


@pytest.mark.native
@pytest.mark.functional
def test_timeout_and_explicit_kill(host_command):
    command = busy_command(host_command)
    started = time.monotonic()
    result = run(ContainerRequest(command=command, timeout_ms=200))
    assert result.timed_out
    assert time.monotonic() - started < 10
    with spawn(ContainerRequest(command=command, timeout_ms=10000)) as process:
        assert process.try_wait() is None
        process.kill()
        assert not process.wait().timed_out
    with pytest.raises(ValueError, match="closed"):
        process.try_wait()


@pytest.mark.native
@pytest.mark.functional
def test_inherited_stdio_has_no_owned_streams(host_command):
    with spawn_with_extended_options(
        ContainerRequest(command=host_command("exit 0"), timeout_ms=10000),
        SpawnExtendedOptions(stdio="inherit"),
    ) as process:
        assert process.standard_input is None
        assert process.standard_output is None
        assert process.standard_error is None
        assert process.wait().exit_code == 0


@pytest.mark.native
def test_merged_pipes_reject_an_unsupported_backend_without_launching():
    with pytest.raises(MxcError) as error:
        spawn_with_extended_options(
            ContainerRequest(command="must-not-run", containment=Lxc()),
            SpawnExtendedOptions(stdio="merged_pipes"),
        )
    assert error.value.code == ErrorCode.UNSUPPORTED_CONTAINMENT
    assert "merged" in error.value.message


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.skipif(os.name != "nt", reason="ProcessContainer-only merged output")
def test_merged_pipes_preserve_stdin_write_order_and_eof(host_command, stdin_request):
    command = host_command(
        "findstr . & echo out-1 & echo err-1 1>&2 & echo out-2 & echo err-2 1>&2 & exit /b 7"
    )
    with spawn_with_extended_options(
        replace(stdin_request, command=command),
        SpawnExtendedOptions(stdio="merged_pipes"),
    ) as process:
        source, output = process.standard_input, process.standard_output
        assert source is not None and output is not None
        assert process.standard_error is None
        with ThreadPoolExecutor() as pool:
            reading = pool.submit(output.read)
            payload = b"python_merged_input\r\n"
            offset = 0
            while offset < len(payload):
                written = source.write(payload[offset:])
                assert written > 0
                offset += written
            source.close()
            value = reading.result(timeout=15)
        assert [line.strip() for line in value.decode().splitlines() if line.strip()] == [
            "python_merged_input",
            "out-1",
            "err-1",
            "out-2",
            "err-2",
        ]
        result = process.wait()
        assert result.exit_code == 7 and not result.timed_out


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.skipif(os.name != "nt", reason="Windows ProcessContainer descendant finalization")
def test_capture_finalizes_exited_parent_before_waiting_for_descendant_pipes(host_command):
    root = os.environ["SystemRoot"]
    command = (
        rf'{root}\System32\cmd.exe /d /c start "" /b '
        rf'{root}\System32\cmd.exe /d /c "for /L %n in (1,0,2) do @rem busy"'
    )
    with spawn(ContainerRequest(command=command, timeout_ms=1000)) as process:
        with ThreadPoolExecutor() as pool:
            future = pool.submit(capture, process)
            try:
                result = future.result(timeout=5)
            finally:
                process.close()
    assert result.exit_code == 0
    assert not result.timed_out


def test_close_unblocks_read_and_frees_only_after_read_returns():
    entered, closed, returned = threading.Event(), threading.Event(), threading.Event()
    events = []

    def read(handle, buffer, length, count):
        entered.set()
        assert closed.wait(5)
        ctypes.cast(count, ctypes.POINTER(ctypes.c_size_t))[0] = 0
        returned.set()
        return 0

    def free(handle):
        assert returned.is_set()
        events.append("free")

    class Fake:
        def function(self, name):
            return {
                "mxc_stream_read": read,
                "mxc_stream_closer_close": lambda _: (closed.set(), 0)[1],
                "mxc_read_stream_free": free,
                "mxc_stream_closer_free": lambda _: events.append("free-closer"),
            }[name]

    stream = ReadStream(Fake(), 1, 2)
    with ThreadPoolExecutor() as pool:
        read_task = pool.submit(stream.read)
        assert entered.wait(5)
        stream.close()
        assert read_task.result(timeout=5) == b""
    stream.close()
    assert events == ["free", "free-closer"]


def test_readinto_rejects_readonly_buffers_before_consuming_output():
    calls = []

    class Fake:
        def function(self, name):
            return lambda *args: calls.append(name)

    stream = ReadStream(Fake(), 1, None)
    with pytest.raises(TypeError, match="writable"):
        stream.readinto(b"immutable")
    assert calls == []
    stream.close()
    assert calls == ["mxc_read_stream_free"]


def test_write_rejects_integer_input_instead_of_writing_zero_bytes():
    from mxc._process import WriteStream

    calls = []

    class Fake:
        def function(self, name):
            return lambda *args: (calls.append(name), 0)[1]

    stream = WriteStream(Fake(), 1)
    with pytest.raises(TypeError):
        stream.write(4096)
    assert calls == []
    stream.close()
    assert calls == ["mxc_stream_flush", "mxc_write_stream_free"]


def test_capture_read_failure_cleans_up_without_waiting_for_workload():
    class Broken:
        def read(self, size):
            raise OSError("forced output failure")

    class Process:
        standard_output = Broken()
        standard_error = None
        _stdin = None
        _stdin_taken = False
        closed = False

        def try_wait(self):
            assert not self.closed
            return None

        def __exit__(self, *args):
            self.closed = True

    process = Process()
    with pytest.raises(OSError, match="forced output failure"):
        capture(process)
    assert process.closed


def test_invalid_spawn_options_reject_before_launch():
    with pytest.raises(MxcError):
        spawn_with_extended_options(
            ContainerRequest(command="echo x"),
            SpawnExtendedOptions(stdio="invalid"),
        )
