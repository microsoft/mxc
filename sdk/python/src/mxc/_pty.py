from ._errors import ErrorCode, MxcError
from ._lifecycle_types import PtySize
from ._models import model
from ._native import SIGNATURES, utf8
from ._process import MxcProcess, check, spawn_json

SIGNATURES.update(
    {
        symbol: (
            "i32",
            (
                "*const c_char",
                "i32",
                "u16",
                "u16",
                "*mut *mut MxcSandbox",
                "*mut MxcErrorDetail",
            ),
        )
        for symbol in ("mxc_spawn_pty_json", "mxc_state_aware_exec_pty")
    }
)
SIGNATURES["mxc_sandbox_pty_resize"] = ("i32", ("*mut MxcSandbox", "u16", "u16"))


def dimensions(size: PtySize) -> None:
    model(size, PtySize)
    if not 1 <= size.rows <= 32767 or not 1 <= size.columns <= 32767:
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "PTY dimensions must be between 1 and 32767")


class MxcPtyProcess(MxcProcess):
    def resize(self, rows: int, columns: int) -> None:
        dimensions(PtySize(rows=rows, columns=columns))
        with self._lock:
            check(
                self._native.function("mxc_sandbox_pty_resize")(
                    self._live(),
                    rows,
                    columns,
                ),
                "PTY resize",
            )


def spawn_pty_json(
    request_json: str,
    size: PtySize,
    *,
    experimental: bool = False,
    timeout_ms: int | None = None,
    existing: bool = False,
) -> MxcPtyProcess:
    dimensions(size)
    process = spawn_json(
        request_json,
        timeout_ms=timeout_ms,
        symbol="mxc_state_aware_exec_pty" if existing else "mxc_spawn_pty_json",
        arguments=(utf8(request_json), int(experimental), size.rows, size.columns),
        process_type=MxcPtyProcess,
    )
    assert isinstance(process, MxcPtyProcess)
    return process
