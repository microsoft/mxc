import ctypes as C
import json
import os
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


@pytest.mark.skipif(os.name != "nt", reason="Windows path namespaces")
@pytest.mark.parametrize("candidate_prefix", ["", "\\\\?\\"])
@pytest.mark.parametrize("root_prefix", ["", "\\\\?\\"])
def test_tool_discovery_excludes_equivalent_windows_system_paths(
    monkeypatch, tmp_path, candidate_prefix, root_prefix
):
    root = tmp_path / "Windows"
    system = root / "System32"
    system.mkdir(parents=True)
    tools = tmp_path / "Windows-tools"
    tools.mkdir()
    monkeypatch.setenv("SystemRoot", root_prefix + str(root))
    result = get_available_tools_policy(
        {"PATH": os.pathsep.join((candidate_prefix + str(system), str(tools)))}
    )
    assert result.readonly_paths == (str(tools),)


@pytest.mark.skipif(os.name != "nt", reason="Windows system-directory discovery")
@pytest.mark.parametrize("prefix", ["", "\\\\?\\"])
def test_tool_discovery_keeps_system_directory_exclusion_with_empty_systemroot(monkeypatch, prefix):
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    monkeypatch.setenv("WINDIR", root)
    monkeypatch.setenv("SystemRoot", "")
    result = get_available_tools_policy({"PATH": prefix + str(Path(root) / "System32")})
    assert not result.readonly_paths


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


@pytest.mark.parametrize(
    ("decision", "native_decision", "result", "state"),
    [
        ("yes", 1, "granted", "granted"),
        ("no", 0, "denied", "denied"),
        ("dismissed", 2, "dismissed", "undetermined"),
        ("broken", -1, None, "undetermined"),
        ("invalid", -1, None, "undetermined"),
    ],
)
def test_telemetry_consent_callback_uses_an_isolated_native_binding(
    monkeypatch, decision, native_decision, result, state
):
    import mxc._telemetry as implementation
    from mxc.v1 import TelemetryConsentPrompt, request_telemetry_consent

    message = {"id": "test-message", "text": "Test consent"}
    prompt = {
        "resourceVersion": 1,
        "locale": "en-US",
        "title": message,
        "body": message,
        "affirmativeLabel": message,
        "negativeLabel": message,
        "learnMoreLabel": message,
        "learnMoreUrl": "https://example.test/consent",
    }
    allocations = {}
    freed = []

    def request(locale, presenter, context, output):
        assert locale == b"en-US"
        assert presenter(json.dumps(prompt).encode(), None) == native_decision
        buffer = C.create_string_buffer(
            json.dumps(
                {
                    "result": result,
                    "storedState": state,
                    "effectiveState": state,
                    "policy": "unrestricted",
                }
            ).encode()
        )
        pointer = C.cast(buffer, C.c_void_p).value
        allocations[pointer] = buffer
        C.cast(output, C.POINTER(C.c_void_p))[0] = pointer
        return 0

    def free(pointer):
        allocations.pop(pointer)
        freed.append(pointer)

    class Runtime:
        def function(self, name):
            return {
                "mxc_telemetry_request_consent": request,
                "mxc_string_free": free,
            }[name]

    monkeypatch.setattr(implementation, "native", Runtime)

    def present(value):
        assert isinstance(value, TelemetryConsentPrompt)
        assert value.title.text == "Test consent"
        if decision == "broken":
            raise ValueError("presenter failed")
        return decision

    if result is None:
        with pytest.raises(MxcError, match="presenter failed") as error:
            request_telemetry_consent(present, "en-US")
        assert isinstance(error.value.__cause__, ValueError if decision == "broken" else MxcError)
    else:
        outcome = request_telemetry_consent(present, "en-US")
        assert outcome.result == result
        assert outcome.stored_state == outcome.effective_state == state
    assert not allocations
    assert len(freed) == 1
