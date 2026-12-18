"""Check Python declarations against the release-coupled Rust C ABI."""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import mxc.v1  # noqa: E402, F401
import mxc.v1.dev  # noqa: E402, F401
from mxc._native import (  # noqa: E402
    _TYPES,
    SIGNATURES,  # noqa: E402
    ErrorDetail,
    RunResult,
    StateResult,
)
from mxc._process import _STDIO_MODES  # noqa: E402
from mxc.v1 import ErrorCode  # noqa: E402


def main() -> None:
    root = Path(__file__).resolve().parents[3]
    source = "\n".join(
        file.read_text(encoding="utf-8") for file in (root / "src/ffi/mxc_ffi/src").glob("*.rs")
    )
    for name, (result, arguments) in SIGNATURES.items():
        match = re.search(
            rf'extern "C" fn {name}\s*\((.*?)\)\s*(?:->\s*([^{{]+))?\s*{{',
            source,
            re.S,
        )
        if match is None:
            raise RuntimeError(f"Native symbol missing: {name}")
        actual = tuple(
            argument.split(":", 1)[1].strip()
            for argument in match[1].split(",")
            if argument.strip()
        )
        actual_result = match[2].strip() if match[2] else "()"
        if (result, arguments) != (actual_result, actual):
            raise RuntimeError(f"ABI drift: {name}: {(actual_result, actual)}")
    field_types = {**_TYPES, "MxcErrorDetail": ErrorDetail}
    for rust_name, python_type in (
        ("MxcErrorDetail", ErrorDetail),
        ("MxcRunResult", RunResult),
        ("MxcStateAwareResult", StateResult),
    ):
        match = re.search(
            rf"#\[repr\(C\)\]\s*pub struct {rust_name}\s*\{{(.*?)\n\}}",
            source,
            re.S,
        )
        if match is None:
            raise RuntimeError(f"Native C-layout result struct missing: {rust_name}")
        rust_fields = re.findall(r"pub (\w+): ([^,\n]+),", match[1])
        expected = [(name, field_types[kind.strip()]) for name, kind in rust_fields]
        if expected != python_type._fields_:
            raise RuntimeError(f"ABI result layout drift: {rust_name}")
    for status, code in enumerate(ErrorCode, 1):
        if not re.search(rf"pub const MXC_STATUS_{code.name}: i32 = {status};", source):
            raise RuntimeError(f"Native status-code drift: {code.name}")
    for mode, value in _STDIO_MODES.items():
        if not re.search(rf"pub const MXC_SPAWN_STDIO_{mode.upper()}: i32 = {value};", source):
            raise RuntimeError(f"Native stdio-mode drift: {mode}")
    print(
        f"Python ABI declarations OK: {len(SIGNATURES)} functions, "
        "3 result layouts, 12 statuses, 3 stdio modes"
    )


if __name__ == "__main__":
    main()
