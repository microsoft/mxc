import ctypes as C
import sys
from dataclasses import dataclass

from ._errors import ErrorCode, MxcError
from ._json import decode
from ._models import read_model
from ._native import SIGNATURES, ErrorDetail, native, text, utf8
from ._requests import prepare
from ._types import ContainerRequest

SIGNATURES["mxc_probe_request_json_with_error"] = (
    "i32",
    ("*const c_char", "*mut *mut c_char", "*mut MxcErrorDetail"),
)


@dataclass(frozen=True)
class UiCapabilitySupport:
    can_block_clipboard_read: bool
    can_block_clipboard_write: bool
    can_block_input_injection: bool
    can_block_input_method_changes: bool
    can_block_external_ui_objects: bool
    can_block_global_ui_namespace: bool
    can_block_desktop_switching: bool
    can_block_logoff_or_shutdown: bool
    can_block_system_parameter_changes: bool
    can_block_display_settings_changes: bool


@dataclass(frozen=True)
class ProbeFacts:
    base_container_api_present: bool
    native_capture_available: bool
    guarded_capture_available: bool
    bfscfg_present: bool
    bfs_compiled_in: bool
    base_container_supports_deny_paths: bool
    base_container_supports_enumerate_paths: bool
    base_container_supports_ingress_host_loopback_allow: bool
    base_container_supports_identityless_loopback_proxy: bool
    isolation_session_available: bool
    hyperlight_available: bool
    ui_capabilities: UiCapabilitySupport


@dataclass(frozen=True)
class ProbeOutput:
    warnings: tuple[str, ...]
    probes: ProbeFacts
    tier: str | None = None
    needs_dacl_augmentation: bool | None = None
    error: str | None = None


def probe(request: ContainerRequest | None = None) -> ProbeOutput:
    if sys.platform != "win32":
        raise MxcError(
            ErrorCode.UNSUPPORTED_CONTAINMENT, "ProcessContainer probing is Windows-only"
        )
    runtime = native()
    request_bytes = utf8(prepare(request)) if request is not None else None
    pointer, detail = C.c_void_p(), ErrorDetail()
    try:
        status = runtime.function("mxc_probe_request_json_with_error")(
            request_bytes,
            C.byref(pointer),
            C.byref(detail),
        )
        if status != 0:
            raise runtime.error(status, detail)
        value = text(pointer.value)
        if value is None:
            raise MxcError(ErrorCode.BACKEND_ERROR, "Native probe returned a null success result")
        return read_model(ProbeOutput, decode(value))
    finally:
        runtime.function("mxc_string_free")(pointer.value)
        runtime.function("mxc_error_detail_free")(C.byref(detail))
