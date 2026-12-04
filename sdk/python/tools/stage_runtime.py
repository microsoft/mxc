"""Stage an existing native build; never build or download runtime code."""

import argparse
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
    optional = [
        "wslcsdk.dll",
        "wxc-wslc-daemon.exe",
        "mxc-wslc-gateway.tar",
        "wxc-windows-sandbox-daemon.exe",
        "wxc-windows-sandbox-guest.exe",
    ]
    source = args.native_dir.resolve(strict=True)
    for name in names:
        if not (source / name).is_file():
            parser.error(f"Required native asset is missing: {source / name}")
    destination = args.destination or Path(__file__).resolve().parents[1] / "src/mxc/_native"
    destination.mkdir(parents=True, exist_ok=True)
    for name in names + optional:
        asset = source / name
        if asset.is_file():
            shutil.copy2(asset, destination / name)
        elif (destination / name).is_file():
            (destination / name).unlink()
    print(f"Staged native runtime from {source} into {destination}")


if __name__ == "__main__":
    main()
