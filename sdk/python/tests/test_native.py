from pathlib import Path
from types import SimpleNamespace

import pytest

from mxc._native import Native, utf8
from mxc.v1 import ErrorCode, MxcError, get_available_backends, get_platform_support


def test_missing_library_reports_the_selected_path(tmp_path):
    path = tmp_path / "missing.dll"
    with pytest.raises(MxcError, match="Cannot load MXC") as error:
        Native(path)
    assert str(path) in str(error.value)
    assert error.value.code == ErrorCode.BACKEND_UNAVAILABLE


def test_mismatched_runtime_is_not_accepted(monkeypatch, tmp_path):
    class Function:
        def __call__(self):
            return b"0.0.0"

    monkeypatch.setattr("mxc._native.C.CDLL", lambda path: SimpleNamespace(mxc_version=Function()))
    with pytest.raises(MxcError, match="version must match"):
        Native(tmp_path / "wrong.dll")


@pytest.mark.parametrize("value", ["a\0b", "\ud800", 42, None])
def test_invalid_input_never_crosses_the_c_boundary(value):
    with pytest.raises(MxcError):
        utf8(value)


@pytest.mark.native
def test_native_discovery_returns_owned_python_values():
    support = get_platform_support()
    backends = get_available_backends()
    assert isinstance(support.is_supported, bool)
    assert isinstance(support.available_methods, tuple)
    assert all(backend.backend for backend in backends)
    # A subsequent native call must not invalidate previously copied data.
    get_platform_support()
    assert all(isinstance(backend.capabilities, tuple) for backend in backends)


def test_abi_declarations_match_rust_source():
    import runpy

    result = runpy.run_path(str(Path(__file__).parents[1] / "tools/check_abi.py"))
    result["main"]()
