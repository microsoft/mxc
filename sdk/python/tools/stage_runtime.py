"""Stage an existing native build; never build or download runtime code."""

import argparse
import filecmp
import shutil
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-dir", type=Path, required=True)
    parser.add_argument("--destination", type=Path)
    args = parser.parse_args()
    names = {
        "win32": ["mxc_ffi.dll"],
        "linux": ["libmxc_ffi.so"],
        "darwin": ["libmxc_ffi.dylib"],
    }[sys.platform]
    optional = (
        [
            "wslcsdk.dll",
            "wxc-wslc-daemon.exe",
            "mxc-wslc-gateway.tar",
            "wxc-windows-sandbox-daemon.exe",
            "wxc-windows-sandbox-guest.exe",
        ]
        if sys.platform == "win32"
        else []
    )
    source = args.native_dir.resolve(strict=True)
    for name in names:
        if not (source / name).is_file():
            parser.error(f"Required native asset is missing: {source / name}")
    destination = args.destination or Path(__file__).resolve().parents[1] / "src/mxc/_native"
    destination.mkdir(parents=True, exist_ok=True)
    known = [
        "mxc_ffi.dll",
        "libmxc_ffi.so",
        "libmxc_ffi.dylib",
        "wslcsdk.dll",
        "wxc-wslc-daemon.exe",
        "mxc-wslc-gateway.tar",
        "wxc-windows-sandbox-daemon.exe",
        "wxc-windows-sandbox-guest.exe",
    ]
    for name in known:
        asset = source / name
        if name in names + optional and asset.is_file():
            target = destination / name
            if asset.resolve() != target.resolve() and (
                not target.is_file() or not filecmp.cmp(asset, target, shallow=False)
            ):
                try:
                    shutil.copy2(asset, target)
                except PermissionError as error:
                    raise RuntimeError(
                        f"Cannot replace native asset {target}; it may still be in use. "
                        "Wait for owned runtimes to idle or select a fresh staging directory."
                    ) from error
        elif (destination / name).is_file():
            (destination / name).unlink()
    print(f"Staged native runtime from {source} into {destination}")


if __name__ == "__main__":
    main()
