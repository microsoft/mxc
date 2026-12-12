import ctypes as C

from ._json import decode, object_value, string, strings
from ._native import SIGNATURES, RunResult, native, text, utf8
from ._types import (
    CaptureDenialsError,
    CaptureDenialsResult,
    ExecutionMetadata,
    ExecutionResult,
)

SIGNATURES.update(
    {
        "mxc_run_json": ("i32", ("*const c_char", "i32", "*mut MxcRunResult")),
        "mxc_run_result_free": ("()", ("*mut MxcRunResult",)),
    }
)


def metadata(value: object) -> ExecutionMetadata | None:
    if value is None:
        return None
    source = object_value(value, "execution metadata")
    capture = source.get("captureDenials")
    error = source.get("captureDenialsError")
    result = None
    failure = None
    if capture is not None:
        item = object_value(capture, "capture denials")
        exit_code, count = item.get("exitCode"), item.get("totalDenials")
        truncated = item.get("deniedResourcesTruncated")
        if type(exit_code) is not int or type(count) is not int or type(truncated) is not bool:
            from ._errors import ErrorCode, MxcError

            raise MxcError(ErrorCode.BACKEND_ERROR, "Invalid native capture metadata")
        path = item.get("etlPath")
        result = CaptureDenialsResult(
            string(item.get("outputPath"), "output path"),
            exit_code,
            count,
            truncated,
            string(path, "ETL path") if path is not None else None,
        )
    if error is not None:
        item = object_value(error, "capture error")
        failure = CaptureDenialsError(
            string(item.get("message"), "message"),
            string(item.get("etlPath"), "ETL path"),
        )
    return ExecutionMetadata(result, failure)


def run_json(request_json: str, experimental: bool = False) -> ExecutionResult:
    runtime = native()
    result = RunResult()
    try:
        status = runtime.function("mxc_run_json")(
            utf8(request_json), int(experimental), C.byref(result)
        )
        if status != 0:
            raise runtime.error(status, result.error)
        warning_json = text(result.warnings_json_utf8)
        output_json = text(result.output_metadata_json_utf8)
        return ExecutionResult(
            text(result.stdout_utf8) or "",
            text(result.stderr_utf8) or "",
            result.exit_code,
            bool(result.timed_out),
            strings(decode(warning_json), "warnings") if warning_json is not None else (),
            metadata(decode(output_json)) if output_json is not None else None,
        )
    finally:
        runtime.function("mxc_run_result_free")(C.byref(result))
