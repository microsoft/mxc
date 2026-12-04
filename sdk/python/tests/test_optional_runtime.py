import pytest

from mxc._native import Native
from mxc._version import __version__
from mxc.v1 import MxcError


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
