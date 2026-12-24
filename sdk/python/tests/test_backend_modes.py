import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from mxc.v1 import (
    Bubblewrap,
    ContainerRequest,
    IsolationSession,
    Lxc,
    NetworkEgress,
    NetworkIngress,
    NetworkPolicy,
    ProcessContainer,
    Seatbelt,
    Wslc,
    get_available_backends,
    run,
    spawn,
    spawn_with_pty,
)


@pytest.mark.native
@pytest.mark.functional
@pytest.mark.parametrize(
    "backend",
    [
        "processcontainer",
        "bubblewrap",
        "lxc",
        "seatbelt",
        "isolation_session",
        "wslc",
    ],
)
def test_concrete_backend_modes(backend):
    required = os.environ.get("MXC_PYTHON_BACKEND")
    if required and backend != required:
        pytest.skip("A different concrete backend was selected")
    if backend not in {value.backend for value in get_available_backends()}:
        if required == backend:
            pytest.fail(f"Required concrete backend unavailable: {backend}")
        pytest.skip(f"Concrete backend unavailable: {backend}")
    containment = {
        "processcontainer": ProcessContainer,
        "bubblewrap": Bubblewrap,
        "lxc": Lxc,
        "seatbelt": Seatbelt,
        "isolation_session": IsolationSession,
        "wslc": Wslc,
    }[backend]()
    command = (
        rf"{os.environ['SystemRoot']}\System32\cmd.exe /c echo python_backend_ok"
        if backend in ("processcontainer", "isolation_session")
        else "echo python_backend_ok"
    )
    network = (
        NetworkPolicy(
            egress=NetworkEgress(default="allow"),
            ingress=NetworkIngress(default="allow", host_loopback="allow"),
        )
        if backend in ("isolation_session", "wslc")
        else None
    )
    request = ContainerRequest(
        command=command,
        containment=containment,
        network=network,
        timeout_ms=30000,
    )
    assert "python_backend_ok" in run(request).stdout
    with spawn(request) as process:
        stdout, stderr = process.standard_output, process.standard_error
        assert stdout is not None
        with ThreadPoolExecutor() as pool:
            output = pool.submit(stdout.read)
            error = pool.submit(stderr.read) if stderr is not None else None
            assert process.wait().exit_code == 0
            assert b"python_backend_ok" in output.result(timeout=30)
            if error is not None:
                error.result(timeout=30)
    if backend in ("bubblewrap", "lxc", "seatbelt", "isolation_session"):
        with spawn_with_pty(request) as process:
            stdout = process.standard_output
            assert stdout is not None
            with ThreadPoolExecutor() as pool:
                output = pool.submit(stdout.read)
                assert process.wait().exit_code == 0
                assert b"python_backend_ok" in output.result(timeout=30)
