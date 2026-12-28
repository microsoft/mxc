import os
import sys

import pytest

from mxc.v1 import ContainerRequest, FilesystemPolicy, get_available_backends


@pytest.fixture
def host_command():
    available = {backend.backend for backend in get_available_backends()}
    expected = {"win32": "processcontainer", "linux": "bubblewrap", "darwin": "seatbelt"}[
        sys.platform
    ]
    if expected not in available:
        message = f"Required native backend unavailable: {expected}"
        if os.environ.get("MXC_PYTHON_REQUIRE_EXECUTION") == "1":
            pytest.fail(message)
        pytest.skip(message)
    if os.name == "nt":
        return lambda script: rf"{os.environ['SystemRoot']}\System32\cmd.exe /d /c {script}"
    return lambda script: script


@pytest.fixture
def stdin_request(host_command, tmp_path):
    command = host_command("findstr .") if os.name == "nt" else "cat"
    # External tools need a readable cwd; ProcessContainer's drive root may be inaccessible.
    return ContainerRequest(
        command=command,
        working_directory=str(tmp_path),
        filesystem=FilesystemPolicy(readonly_paths=[str(tmp_path)]),
        timeout_ms=10000,
    )
