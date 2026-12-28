"""Private, release-coupled C ABI binding. Never unload while handles exist."""

import ctypes as C
import os
import sys
import sysconfig
import threading
from importlib.metadata import PackageNotFoundError, version as package_version
from importlib.resources import files
from pathlib import Path
from typing import Any

from ._errors import ErrorCode, MxcError
from ._json import decode
from ._version import PRODUCT_VERSION, __version__


class ErrorDetail(C.Structure):
    _fields_ = [
        ("message_utf8", C.c_void_p),
        ("operation_utf8", C.c_void_p),
        ("native_code_utf8", C.c_void_p),
        ("remediation_utf8", C.c_void_p),
        ("details_json_utf8", C.c_void_p),
    ]


class RunResult(C.Structure):
    _fields_ = [
        ("status", C.c_int32),
        ("exit_code", C.c_int32),
        ("timed_out", C.c_int32),
        ("stdout_utf8", C.c_void_p),
        ("stderr_utf8", C.c_void_p),
        ("error", ErrorDetail),
        ("output_metadata_json_utf8", C.c_void_p),
        ("warnings_json_utf8", C.c_void_p),
    ]


class StateResult(C.Structure):
    _fields_ = [("status", C.c_int32), ("response_json_utf8", C.c_void_p), ("error", ErrorDetail)]


# Rust type names also drive the source drift check.
_TYPES: dict[str, Any] = {
    "()": None,
    "i32": C.c_int32,
    "u32": C.c_uint32,
    "u16": C.c_uint16,
    "usize": C.c_size_t,
    "isize": C.c_ssize_t,
    "*const c_char": C.c_char_p,
    "*mut c_char": C.c_void_p,
    "*mut *mut c_char": C.POINTER(C.c_void_p),
    "*mut MxcErrorDetail": C.POINTER(ErrorDetail),
    "*mut MxcRunResult": C.POINTER(RunResult),
    "*mut MxcStateAwareResult": C.POINTER(StateResult),
}
SIGNATURES: dict[str, tuple[str, tuple[str, ...]]] = {
    "mxc_version": ("*const c_char", ()),
    "mxc_string_free": ("()", ("*mut c_char",)),
    "mxc_error_detail_free": ("()", ("*mut MxcErrorDetail",)),
    "mxc_available_backends_json": ("*mut c_char", ()),
    "mxc_platform_support_json": ("*mut c_char", ()),
    "mxc_register_runtime_directory": (
        "i32",
        ("*const c_char", "*const c_char", "*mut MxcErrorDetail"),
    ),
}


def text(pointer: int | None) -> str | None:
    if pointer is None:
        return None
    try:
        return C.string_at(pointer).decode("utf-8")
    except UnicodeDecodeError as error:
        raise MxcError(ErrorCode.BACKEND_ERROR, "Native runtime returned invalid UTF-8") from error


def utf8(value: str) -> bytes:
    if not isinstance(value, str) or "\0" in value:
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Expected text without NUL characters")
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Input is not valid UTF-8") from error


class Native:
    def __init__(self, path: Path | None = None) -> None:
        name = {
            "win32": "mxc_ffi.dll",
            "linux": "libmxc_ffi.so",
            "darwin": "libmxc_ffi.dylib",
        }.get(sys.platform)
        if name is None:
            raise MxcError(ErrorCode.BACKEND_UNAVAILABLE, f"Unsupported platform: {sys.platform}")
        directory = Path(os.environ.get("MXC_FFI_DIR") or Path(__file__).parent / "_native")
        self.path = (path or directory / name).resolve()
        self._directory: Any = None
        try:
            if sys.platform == "win32":
                self._directory = os.add_dll_directory(str(self.path.parent))
            self.library = C.CDLL(str(self.path))
            version = self.function("mxc_version")()
            if not isinstance(version, bytes) or version.decode("utf-8") != PRODUCT_VERSION:
                raise MxcError(
                    ErrorCode.BACKEND_UNAVAILABLE,
                    f"Native library version must match Python SDK product {PRODUCT_VERSION}",
                )
        except (OSError, UnicodeDecodeError) as error:
            raise MxcError(
                ErrorCode.BACKEND_UNAVAILABLE,
                f"Cannot load MXC native runtime at {self.path}",
                remediation="Install the wheel for this OS and process architecture.",
            ) from error
        self._bootstrap_optional_runtime()

    def _bootstrap_optional_runtime(self) -> None:
        if sysconfig.get_platform() != "win-amd64":
            return
        try:
            installed = package_version("microsoft-mxc-nvx-runtime-win-amd64")
        except PackageNotFoundError:
            return
        if installed != __version__:
            raise MxcError(
                ErrorCode.BACKEND_UNAVAILABLE,
                "Optional runtime and Python SDK versions must match",
            )
        try:
            directory = Path(str(files("mxc_nvx_runtime").joinpath("aci-edge-sandboxes"))).resolve(
                strict=True,
            )
        except (OSError, ModuleNotFoundError) as error:
            raise MxcError(
                ErrorCode.BACKEND_UNAVAILABLE,
                "Invalid optional runtime installation",
            ) from error
        if not directory.is_dir():
            raise MxcError(ErrorCode.BACKEND_UNAVAILABLE, "Optional runtime directory is missing")
        detail = ErrorDetail()
        try:
            status = self.function("mxc_register_runtime_directory")(
                b"microvm",
                utf8(str(directory)),
                C.byref(detail),
            )
            if status != 0:
                raise self.error(status, detail)
        finally:
            self.function("mxc_error_detail_free")(C.byref(detail))

    def function(self, name: str) -> Any:
        result, arguments = SIGNATURES[name]
        try:
            function = getattr(self.library, name)
        except AttributeError as error:
            raise MxcError(
                ErrorCode.BACKEND_UNAVAILABLE,
                f"Native runtime is missing required symbol {name}",
            ) from error
        function.argtypes = [_TYPES[value] for value in arguments]
        function.restype = _TYPES[result]
        return function

    def owned_json(self, name: str) -> object:
        pointer = self.function(name)()
        if not pointer:
            raise MxcError(ErrorCode.BACKEND_ERROR, f"{name} returned a null result")
        try:
            value = text(pointer)
            assert value is not None
            return decode(value)
        finally:
            self.function("mxc_string_free")(pointer)

    def error(self, status: int, detail: ErrorDetail) -> MxcError:
        codes = tuple(ErrorCode)
        code = codes[status - 1] if 1 <= status <= len(codes) else ErrorCode.BACKEND_ERROR
        details = text(detail.details_json_utf8)
        return MxcError(
            code,
            text(detail.message_utf8) or f"MXC native operation failed (status {status})",
            operation=text(detail.operation_utf8),
            native_code=text(detail.native_code_utf8),
            remediation=text(detail.remediation_utf8),
            details=decode(details) if details is not None else None,
            ffi_status=status,
        )


_lock = threading.Lock()
_instance: Native | None = None


def native() -> Native:
    global _instance
    with _lock:
        if _instance is None:
            _instance = Native()
        return _instance
