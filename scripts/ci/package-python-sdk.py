#!/usr/bin/env python3
"""Build wheels from existing native artifacts without compiling native code."""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

TARGETS = {
    "x86_64-pc-windows-msvc": ("win_amd64", "mxc_ffi.dll", 0x8664),
    "aarch64-pc-windows-msvc": ("win_arm64", "mxc_ffi.dll", 0xAA64),
    "x86_64-unknown-linux-gnu": ("linux_x86_64", "libmxc_ffi.so", 62),
    "aarch64-unknown-linux-gnu": ("linux_aarch64", "libmxc_ffi.so", 183),
    "aarch64-apple-darwin": ("macosx_15_0_arm64", "libmxc_ffi.dylib", 0x0100000C),
}
WSLC = ("wslcsdk.dll", "wxc-wslc-daemon.exe", "mxc-wslc-gateway.tar")
SIDECARS = ("wxc-windows-sandbox-daemon.exe", "wxc-windows-sandbox-guest.exe")


def verify_machine(library: Path, target: str) -> None:
    _, _, expected = TARGETS[target]
    with library.open("rb") as stream:
        header = stream.read(64)
        if target.endswith("windows-msvc"):
            if header[:2] != b"MZ":
                raise ValueError("Expected a Windows PE library")
            stream.seek(struct.unpack_from("<I", header, 60)[0])
            signature = stream.read(6)
            if signature[:4] != b"PE\0\0":
                raise ValueError("Invalid PE signature")
            actual = struct.unpack_from("<H", signature, 4)[0]
        elif target.endswith("linux-gnu"):
            if header[:6] != b"\x7fELF\x02\x01":
                raise ValueError("Expected a little-endian 64-bit ELF library")
            actual = struct.unpack_from("<H", header, 18)[0]
        else:
            if header[:4] != b"\xcf\xfa\xed\xfe":
                raise ValueError("Expected a 64-bit little-endian Mach-O library")
            actual = struct.unpack_from("<I", header, 4)[0]
    if actual != expected:
        raise ValueError(f"Native architecture does not match {target}: {actual:#x}")


def run(*arguments: str, cwd: Path, env: dict[str, str] | None = None) -> None:
    subprocess.run(arguments, cwd=cwd, env=env, check=True)


def build(project: Path, output: Path, tag: str) -> list[Path]:
    env = {**os.environ, "MXC_WHEEL_PLATFORM": tag}
    run(
        sys.executable, "-m", "build", "--wheel", "--no-isolation", cwd=project, env=env
    )
    wheels = list((project / "dist").glob("*.whl"))
    if len(wheels) != 1:
        raise RuntimeError("Expected exactly one newly built wheel")
    output.mkdir(parents=True, exist_ok=True)
    result = []
    for wheel in wheels:
        destination = output / wheel.name
        shutil.copy2(wheel, destination)
        result.append(destination)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--native-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-wslc", action="store_true")
    parser.add_argument("--require-nvx", action="store_true")
    parser.add_argument("--wheelhouse", action="store_true")
    parser.add_argument("--linux-library-path")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    native, output = args.native_dir.resolve(strict=True), args.output.resolve()
    tag, library_name, _ = TARGETS[args.target]
    library = native / library_name
    verify_machine(library, args.target)
    present_wslc = [name for name in WSLC if (native / name).is_file()]
    if (args.require_wslc or present_wslc) and len(present_wslc) != len(WSLC):
        raise RuntimeError(
            "WSLC runtime must include its SDK, daemon, and gateway image together"
        )
    bundle = native / "aci-edge-sandboxes"
    if args.require_nvx and not (bundle / "bundle-manifest.json").is_file():
        raise RuntimeError("Required signed NVX bundle is absent")
    with tempfile.TemporaryDirectory(prefix="mxc-python-package-") as directory:
        root = Path(directory)
        sdk = root / "sdk"
        shutil.copytree(
            repo / "sdk/python",
            sdk,
            ignore=shutil.ignore_patterns(
                "_native",
                ".venv",
                "build",
                "dist",
                "*.egg-info",
                "__pycache__",
                ".*cache",
            ),
        )
        shutil.copy2(repo / "LICENSE.md", sdk / "LICENSE.md")
        runtime = sdk / "src/mxc/_native"
        runtime.mkdir()
        for name in (library_name, *present_wslc, *SIDECARS):
            source = native / name
            if source.is_file():
                shutil.copy2(source, runtime / name)
        wheels = build(sdk, root / "base-wheels", tag)
        if "linux" in args.target:
            # Repair runs on the target architecture so it finds matching OpenSSL dependencies.
            repair_env = dict(os.environ)
            if args.linux_library_path:
                repair_env["AUDITWHEEL_LD_LIBRARY_PATH"] = args.linux_library_path
            repaired = root / "repaired"
            run(
                sys.executable,
                "-m",
                "auditwheel",
                "repair",
                "--plat",
                "auto",
                "--wheel-dir",
                str(repaired),
                str(wheels[0]),
                cwd=root,
                env=repair_env,
            )
            candidates = list(repaired.glob("*.whl"))
            if len(candidates) != 1:
                raise RuntimeError("Linux repair did not produce exactly one wheel")
            architecture = tag.removeprefix("linux_")
            policies = [
                int(match[1])
                for match in re.finditer(
                    rf"manylinux_2_(\d+)_{architecture}(?:\.|-)",
                    candidates[0].name,
                )
            ]
            if not policies or min(policies) > 39:
                raise RuntimeError(
                    "Native artifact requires a newer glibc than the supported 2.39"
                )
            # Auto repair infers cross architectures; conservatively retain the supported floor.
            run(
                sys.executable,
                "-m",
                "wheel",
                "tags",
                "--platform-tag",
                tag.replace("linux_", "manylinux_2_39_"),
                "--remove",
                str(candidates[0]),
                cwd=root,
            )
            output.mkdir(parents=True, exist_ok=True)
            for candidate in repaired.glob("*.whl"):
                shutil.copy2(candidate, output / candidate.name)
        elif "apple" in args.target:
            run(
                "delocate-wheel",
                "--require-archs",
                "arm64",
                "-w",
                str(output),
                str(wheels[0]),
                cwd=root,
            )
        else:
            output.mkdir(parents=True, exist_ok=True)
            shutil.copy2(wheels[0], output / wheels[0].name)
        if args.target == "x86_64-pc-windows-msvc" and bundle.is_dir():
            project = root / "nvx"
            shutil.copytree(repo / "sdk/python-nvx-runtime", project)
            shutil.copy2(sdk / "setup.py", project / "setup.py")
            shutil.copy2(repo / "LICENSE.md", project / "LICENSE.md")
            assets = project / "src/mxc_nvx_runtime"
            assets.mkdir(parents=True)
            (assets / "__init__.py").write_text(
                '"""Optional MXC native runtime assets."""\n'
            )
            shutil.copy2(sdk / "src/mxc/_version.py", assets / "_version.py")
            shutil.copytree(bundle, assets / bundle.name)
            build(project, output, "win_amd64")
    if args.wheelhouse:
        output.mkdir(parents=True, exist_ok=True)
        run(
            sys.executable,
            "-m",
            "pip",
            "download",
            "--only-binary=:all:",
            "--constraint",
            str(repo / "sdk/python/requirements-ci.txt"),
            "--dest",
            str(output / "test-dependencies"),
            "pytest>=8",
            "pytest-asyncio>=0.24",
            cwd=repo,
        )
    for wheel in output.glob("microsoft_mxc-*.whl"):
        with zipfile.ZipFile(wheel) as archive:
            if any("aci-edge-sandboxes" in name for name in archive.namelist()):
                raise RuntimeError("Base SDK wheel contains the optional NVX bundle")
    print(f"Python wheels ready: {output}")


if __name__ == "__main__":
    main()
