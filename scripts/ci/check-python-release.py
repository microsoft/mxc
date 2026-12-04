#!/usr/bin/env python3
"""Verify the complete Python release inventory before publishing."""

import argparse
import email
import glob
import zipfile
from pathlib import Path

from markdown_it import MarkdownIt
from packaging.metadata import InvalidMetadata, Metadata

PLATFORMS = {
    "win_amd64": "mxc_ffi.dll",
    "win_arm64": "mxc_ffi.dll",
    "manylinux_2_39_x86_64": "libmxc_ffi.so",
    "manylinux_2_39_aarch64": "libmxc_ffi.so",
    "macosx_15_0_arm64": "libmxc_ffi.dylib",
}


def check_wheel(path: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        records = [
            member
            for member in archive.namelist()
            if member.endswith(".dist-info/METADATA")
        ]
        if len(records) != 1:
            raise ValueError(f"{path.name}: expected exactly one metadata record")
        try:
            metadata = Metadata.from_email(
                archive.read(records[0]).decode("utf-8"), validate=True
            )
        except (UnicodeError, InvalidMetadata, ExceptionGroup) as error:
            raise ValueError(f"{path.name}: invalid package metadata") from error
    if not metadata.description or not metadata.description.strip():
        raise ValueError(f"{path.name}: package README is missing")
    if metadata.description_content_type is None or (
        metadata.description_content_type.split(";", 1)[0].strip().lower()
        != "text/markdown"
    ):
        raise ValueError(f"{path.name}: package README must use text/markdown")
    if not MarkdownIt("commonmark").render(metadata.description).strip():
        raise ValueError(f"{path.name}: package README rendered no content")


def verify(directory: Path) -> str:
    wheels = sorted(directory.glob("*.whl"))
    if len(wheels) != 6:
        raise ValueError(
            "Release requires five base wheels and one optional NVX runtime wheel"
        )
    seen = set()
    versions = set()
    runtime = False
    for wheel in wheels:
        check_wheel(wheel)
        name, version, python, abi, platform = wheel.name[:-4].rsplit("-", 4)
        if (python, abi) != ("py3", "none"):
            raise ValueError(f"Unexpected Python/ABI wheel tag: {wheel.name}")
        with zipfile.ZipFile(wheel) as archive:
            members = archive.namelist()
            metadata_files = [
                member for member in members if member.endswith(".dist-info/METADATA")
            ]
            wheel_files = [
                member for member in members if member.endswith(".dist-info/WHEEL")
            ]
            if len(metadata_files) != 1 or len(wheel_files) != 1:
                raise ValueError(
                    "Wheel must contain exactly one metadata and tag record"
                )
            metadata = email.message_from_bytes(archive.read(metadata_files[0]))
            tags = email.message_from_bytes(archive.read(wheel_files[0])).get_all(
                "Tag", []
            )
            if metadata["Version"] != version or any(
                f"py3-none-{tag}" not in tags for tag in platform.split(".")
            ):
                raise ValueError("Wheel filename and package metadata disagree")
            versions.add(version)
            if name == "microsoft_mxc":
                if metadata["Name"] != "microsoft-mxc":
                    raise ValueError("Unexpected base package name")
                matches = set(platform.split(".")) & PLATFORMS.keys()
                if len(matches) != 1 or seen & matches:
                    raise ValueError("Missing, duplicate, or unexpected base platform")
                selected = matches.pop()
                seen.add(selected)
                if f"mxc/_native/{PLATFORMS[selected]}" not in members:
                    raise ValueError("Base wheel is missing its native library")
                if any("aci-edge-sandboxes" in member for member in members):
                    raise ValueError("Optional NVX assets leaked into the base wheel")
            elif name == "microsoft_mxc_nvx_runtime_win_amd64":
                if (
                    runtime
                    or platform != "win_amd64"
                    or (metadata["Name"] != "microsoft-mxc-nvx-runtime-win-amd64")
                ):
                    raise ValueError("Unexpected optional runtime wheel")
                manifest = "mxc_nvx_runtime/aci-edge-sandboxes/bundle-manifest.json"
                if manifest not in members:
                    raise ValueError("Optional runtime wheel has no bundle manifest")
                runtime = True
            else:
                raise ValueError(f"Unexpected package in release payload: {name}")
    if seen != PLATFORMS.keys() or not runtime or len(versions) != 1:
        raise ValueError("Release platform inventory or version consistency failed")
    return versions.pop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--directory", type=Path)
    source.add_argument("--wheels", nargs="+")
    args = parser.parse_args()
    if args.directory is not None:
        version = verify(args.directory)
        print(
            f"Python release inventory OK: {version}, five platforms and optional NVX runtime"
        )
    else:
        wheels = set()
        for pattern in args.wheels:
            matched = glob.glob(pattern)
            if not matched:
                parser.error(f"No wheels matched: {pattern}")
            wheels.update(Path(path).resolve() for path in matched)
        for wheel in sorted(wheels):
            check_wheel(wheel)
            print(f"Wheel metadata and Markdown README OK: {wheel.name}")


if __name__ == "__main__":
    main()
