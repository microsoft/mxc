"""Check Python declarations against the release-coupled Rust C ABI."""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import mxc.v1  # noqa: E402, F401
import mxc.v1.dev  # noqa: E402, F401
from mxc._native import SIGNATURES  # noqa: E402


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
    print(f"Python ABI declarations OK: {len(SIGNATURES)} functions")


if __name__ == "__main__":
    main()
