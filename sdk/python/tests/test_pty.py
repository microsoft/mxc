import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from mxc.v1 import (
    ContainerRequest,
    ErrorCode,
    MxcError,
    PtySize,
    SpawnWithPtyOptions,
    spawn_with_pty,
)


@pytest.mark.parametrize(
    "size",
    [
        PtySize(rows=0),
        PtySize(columns=32768),
        PtySize(rows=True),
    ],
)
def test_invalid_pty_dimensions_fail_before_native_launch(size):
    with pytest.raises(MxcError) as error:
        spawn_with_pty(ContainerRequest(command="echo x"), SpawnWithPtyOptions(size=size))
    assert error.value.code == ErrorCode.MALFORMED_REQUEST


@pytest.mark.native
@pytest.mark.functional
def test_pty_roundtrip_and_resize(host_command):
    if os.name == "nt":
        with pytest.raises(MxcError) as error:
            spawn_with_pty(ContainerRequest(command=host_command("echo x"), timeout_ms=10000))
        assert error.value.code == ErrorCode.UNSUPPORTED_CONTAINMENT
        return
    with spawn_with_pty(
        ContainerRequest(
            command="read line; stty size; printf 'pty_value=%s\\n' \"$line\"",
            timeout_ms=10000,
        )
    ) as process:
        output, source = process.standard_output, process.standard_input
        assert output is not None and source is not None
        with ThreadPoolExecutor() as pool:
            read = pool.submit(output.read)
            process.resize(33, 91)
            assert source.write(b"hello_python\n") == len(b"hello_python\n")
            value = read.result(timeout=15)
        assert b"33 91" in value
        assert b"pty_value=hello_python" in value
        assert process.wait().exit_code == 0
