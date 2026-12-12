#!/usr/bin/env python3
"""Install and test a wheel outside the checkout with native overrides removed."""

import argparse
import os
import shutil
import subprocess
import tempfile
import time
import venv
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def consumer_directory():
    root = Path(tempfile.mkdtemp(prefix="mxc-python-consumer-")).resolve()
    try:
        yield root
    finally:
        # A warm WSLC daemon can hold its installed SDK DLL until its normal idle exit.
        deadline = time.monotonic() + 180
        while root.exists():
            try:
                shutil.rmtree(root)
            except PermissionError as error:
                if os.name != "nt" or time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"Installed consumer cleanup failed: {root}"
                    ) from error
                time.sleep(1)


def verify_results(report: Path, backend: str | None) -> None:
    cases = ET.parse(report).findall(".//testcase")
    passed = {
        case.attrib["name"]
        for case in cases
        if case.find("skipped") is None
        and case.find("failure") is None
        and case.find("error") is None
    }
    required: set[str] = set()
    if backend == "microvm":
        required.add("test_real_packaged_microvm_execution")
    elif backend:
        required.add(f"test_concrete_backend_modes[{backend}]")
    if backend == "processcontainer":
        required.update(
            {
                "test_merged_pipes_preserve_stdin_write_order_and_eof",
                "test_async_merged_pipes_return_combined_output",
                "test_dev_merged_stdio_returns_one_ordered_output_pipe",
            }
        )
    if backend in ("isolation_session", "wslc"):
        required.add(f"test_real_container_lifecycle[{backend}]")
    if backend == "wslc":
        required.add("test_real_container_lifecycle_allows_interrupting_execution_during_stop")
    if not passed or required - passed:
        raise RuntimeError(
            f"Required Python scenarios did not pass: {sorted(required - passed)}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel-directory", type=Path, required=True)
    parser.add_argument(
        "--backend",
        choices=(
            "process",
            "processcontainer",
            "bubblewrap",
            "lxc",
            "seatbelt",
            "isolation_session",
            "wslc",
            "microvm",
        ),
    )
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--with-nvx", action="store_true")
    parser.add_argument("--result", type=Path)
    args = parser.parse_args()
    if args.backend == "microvm" and not args.with_nvx:
        parser.error("MicroVM validation requires --with-nvx")
    repo = Path(__file__).resolve().parents[2]
    wheels = list(args.wheel_directory.resolve().glob("microsoft_mxc-*.whl"))
    if len(wheels) != 1:
        parser.error("Expected exactly one platform-matching base SDK wheel")
    wheel = wheels[0]
    env = dict(os.environ)
    for key in (
        "PYTHONPATH",
        "MXC_FFI_DIR",
        "MXC_BIN_DIR",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_DIR",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_URL",
        "ACI_EDGE_SANDBOXES_AGENT_BUNDLE_SHA256",
        "ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR",
    ):
        env.pop(key, None)
    env["MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS"] = "10"
    env["MXC_WSLC_DAEMON_IDLE_POLL_SECS"] = "1"
    backend = "processcontainer" if args.backend == "process" else args.backend
    if backend:
        env["MXC_PYTHON_BACKEND"] = backend
        env["MXC_PYTHON_REQUIRE_EXECUTION"] = "1"
        if backend in ("isolation_session", "wslc"):
            env["MXC_PYTHON_LIFECYCLE_BACKEND"] = backend
    with consumer_directory() as root:
        venv.EnvBuilder(with_pip=True).create(root / "venv")
        python = (
            root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        )
        flags = []
        if args.offline:
            flags = [
                "--no-index",
                "--find-links",
                str(args.wheel_directory.resolve() / "test-dependencies"),
            ]
        subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--quiet",
                *flags,
                str(wheel),
                "pytest>=8",
                "pytest-asyncio>=0.24",
            ],
            cwd=root,
            env=env,
            check=True,
        )
        if args.with_nvx:
            optional = list(
                args.wheel_directory.resolve().glob(
                    "microsoft_mxc_nvx_runtime_win_amd64-*.whl",
                )
            )
            if len(optional) != 1:
                raise RuntimeError("Expected exactly one optional NVX runtime wheel")
            subprocess.run(
                [
                    str(python),
                    "-m",
                    "pip",
                    "install",
                    "--quiet",
                    "--no-deps",
                    str(optional[0]),
                ],
                cwd=root,
                env=env,
                check=True,
            )
        subprocess.run(
            [
                str(python),
                "-c",
                (
                    "import sys; from pathlib import Path; import mxc; "
                    "assert Path(mxc.__file__).is_relative_to(Path(sys.prefix)), mxc.__file__; "
                    "from mxc.v1 import get_platform_support; print(get_platform_support())"
                ),
            ],
            cwd=root,
            env=env,
            check=True,
        )
        tests = root / "sdk/python/tests"
        shutil.copytree(
            repo / "sdk/python/tests",
            tests,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copytree(repo / "tests/policy/sdk-v1", root / "tests/policy/sdk-v1")
        config = root / "pytest.ini"
        config.write_text(
            "[pytest]\nasyncio_mode=auto\nasyncio_default_fixture_loop_scope=function\n"
            "markers=\n    native: native runtime\n    functional: backend execution\n",
        )
        # Source-only drift checks have no source in this consumer.
        selector = "not test_abi_declarations_match_rust_source"
        if backend == "microvm":
            selector += " and test_real_packaged_microvm_execution"
        elif backend in ("isolation_session", "wslc"):
            selector += (
                " and (test_concrete_backend_modes or test_real_container_lifecycle)"
            )
        elif backend == "lxc":
            selector += " and test_concrete_backend_modes"
        elif backend:
            selector += " and not test_real_container_lifecycle"
        else:
            selector += " and not test_real_container_lifecycle and not test_concrete_backend_modes"
        report = root / "results.xml"
        command = [
            str(python),
            "-m",
            "pytest",
            "-q",
            "-c",
            str(config),
            str(tests),
            "-k",
            selector,
            f"--junitxml={report}",
        ]
        result = subprocess.run(command, cwd=root, env=env, check=False)
        if args.result and report.is_file():
            args.result.resolve().parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(report, args.result)
        if result.returncode:
            raise SystemExit(result.returncode)
        verify_results(report, backend)
        # An absent packaged native library must fail rather than find checkout binaries.
        subprocess.run(
            [
                str(python),
                "-c",
                (
                    "from pathlib import Path; import mxc; "
                    "from mxc.v1 import get_available_backends, MxcError; "
                    "directory=Path(mxc.__file__).parent/'_native'; "
                    "libs=list(directory.glob('*mxc_ffi.*')); assert len(libs)==1; "
                    "libs[0].rename(libs[0].with_suffix('.removed')); "
                    "exec('try:\\n get_available_backends()\\nexcept MxcError:\\n pass\\n"
                    'else:\\n raise AssertionError("missing native asset was accepted")\')'
                ),
            ],
            cwd=root,
            env=env,
            check=True,
        )


if __name__ == "__main__":
    main()
