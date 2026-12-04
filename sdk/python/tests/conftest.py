import os
import sys

import pytest

from mxc.v1 import get_available_backends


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
