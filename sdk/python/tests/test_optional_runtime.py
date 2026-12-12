import json
import os
import sys
from importlib.metadata import version
from importlib.resources import files
from pathlib import Path

import pytest

from mxc._native import Native
from mxc._version import __version__
from mxc.v1 import MxcError
from mxc.v1.dev import JsonOptions, run_json


def test_optional_runtime_version_and_registration_are_explicit(monkeypatch, tmp_path):
    import mxc._native as implementation

    monkeypatch.setattr(implementation.sysconfig, "get_platform", lambda: "win-amd64")
    monkeypatch.setattr(implementation, "package_version", lambda name: "0.0.0")
    runtime = Native.__new__(Native)
    with pytest.raises(MxcError, match="versions must match"):
        runtime._bootstrap_optional_runtime()
    monkeypatch.setattr(implementation, "package_version", lambda name: __version__)
    monkeypatch.setattr(implementation, "files", lambda name: tmp_path)
    with pytest.raises(MxcError, match="Invalid optional runtime"):
        runtime._bootstrap_optional_runtime()
    assets = tmp_path / "aci-edge-sandboxes"
    assets.mkdir()
    calls = []

    def function(name):
        if name == "mxc_register_runtime_directory":
            return lambda backend, directory, detail: (calls.append((backend, directory)), 0)[1]
        assert name == "mxc_error_detail_free"
        return lambda detail: calls.append("freed")

    monkeypatch.setattr(runtime, "function", function)
    runtime._bootstrap_optional_runtime()
    assert calls == [(b"microvm", str(assets).encode()), "freed"]


@pytest.mark.native
@pytest.mark.functional
def test_real_packaged_microvm_execution():
    if os.environ.get("MXC_PYTHON_BACKEND") != "microvm":
        pytest.skip("Required only on the packaged MicroVM validation host")
    assert version("microsoft-mxc-nvx-runtime-win-amd64") == __version__
    assets = Path(str(files("mxc_nvx_runtime").joinpath("aci-edge-sandboxes"))).resolve()
    assert assets.is_relative_to(Path(sys.prefix).resolve())
    assert (assets / "bundle-manifest.json").is_file()
    for key in (
        "MXC_FFI_DIR",
        "MXC_BIN_DIR",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_DIR",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_URL",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_SHA256",
        "ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR",
    ):
        assert key not in os.environ, f"Packaged execution must not use {key}"
    result = run_json(
        json.dumps(
            {
                "version": "1.1.0-alpha",
                "containment": "microvm",
                "microvm": {"image": "mcr.microsoft.com/azurelinux/base/core:3.0"},
                "process": {
                    "commandLine": "printf 'python_packaged_microvm_ok\\n'",
                    "timeout": 120000,
                },
            }
        ),
        JsonOptions(experimental=True),
    )
    assert result.exit_code == 0 and not result.timed_out
    assert "python_packaged_microvm_ok" in result.stdout
