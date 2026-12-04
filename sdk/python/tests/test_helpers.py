import os
import subprocess
import sys
from pathlib import Path

import pytest

from mxc.v1 import ContainerRequest, ErrorCode, MxcError, probe
from mxc.v1.policy.filesystem import (
    get_available_tools_policy,
    get_temporary_files_policy,
    get_user_profile_policy,
)


def test_filesystem_discovery_is_explicit_and_does_not_create_directories(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    result = get_available_tools_policy(
        {
            "PATH": os.pathsep.join((str(tools), str(tools), str(tmp_path / "missing"))),
        }
    )
    assert result.readonly_paths == (str(tools),)
    assert not result.readwrite_paths
    key = "TEMP" if os.name == "nt" else "TMPDIR"
    assert get_temporary_files_policy({key: str(tools)}).readwrite_paths == (str(tools),)
    assert not get_temporary_files_policy({key: str(tmp_path / "missing")}).readwrite_paths
    assert not (tmp_path / "missing").exists()
    assert not get_user_profile_policy({}).readonly_paths


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell history policy")
def test_tool_discovery_grants_history_without_drive_root(tmp_path):
    tools, profile = tmp_path / "pwsh", tmp_path / "profile"
    tools.mkdir()
    (tools / "pwsh.exe").touch()
    policy = get_available_tools_policy({"Path": str(tools), "USERPROFILE": str(profile)})
    assert policy.readonly_paths == (str(tools),)
    assert policy.readwrite_paths == (
        str(profile / "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"),
    )
    assert Path(tools.anchor).as_posix() not in policy.readonly_paths


@pytest.mark.native
def test_request_probe_is_typed_or_explicitly_unsupported():
    if os.name == "nt":
        result = probe(ContainerRequest(command="cmd.exe /c exit 0"))
        assert isinstance(result.probes.base_container_api_present, bool)
        assert isinstance(result.probes.ui_capabilities.can_block_clipboard_read, bool)
    else:
        with pytest.raises(MxcError) as error:
            probe()
        assert error.value.code == ErrorCode.UNSUPPORTED_CONTAINMENT


@pytest.mark.native
def test_telemetry_consent_callbacks_are_isolated_from_real_user_state(tmp_path):
    env = {**os.environ, "LOCALAPPDATA": str(tmp_path)}
    env["PYTHONPATH"] = str(Path(__file__).parents[1] / "src")
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            """
from mxc.v1 import (
    get_telemetry_consent_status, request_telemetry_consent,
    withdraw_telemetry_consent, MxcError,
)
status = get_telemetry_consent_status()
assert status.error is None, status.error
outcome = request_telemetry_consent(lambda prompt: "dismissed")
assert outcome.result in ("dismissed", "notApplicable", "policyBlocked")
if outcome.result == "dismissed":
    def broken(prompt):
        raise ValueError("presenter failed")
    try:
        request_telemetry_consent(broken)
    except MxcError as error:
        assert isinstance(error.__cause__, ValueError)
    else:
        raise AssertionError("presenter failure was lost")
assert withdraw_telemetry_consent().result in ("withdrawn", "notApplicable")
""",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
