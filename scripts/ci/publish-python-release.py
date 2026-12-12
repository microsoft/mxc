#!/usr/bin/env python3
"""Publish validated wheels using the approved service connection and pinned uv."""

import argparse
import configparser
import os
import runpy
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit


def publisher_environment(config_file: Path, repository: str) -> dict[str, str]:
    config = configparser.ConfigParser(interpolation=None)
    try:
        with config_file.open(encoding="utf-8-sig") as source:
            config.read_file(source)
    except (OSError, UnicodeError, configparser.Error):
        raise ValueError("Cannot read the approved publisher credential file") from None
    if not config.has_section(repository):
        raise ValueError(
            "The approved publishing repository is missing from the credential file"
        )
    values = {}
    for key in ("repository", "username", "password"):
        value = config.get(repository, key, fallback="")
        if not value.strip():
            raise ValueError(f"The approved publishing entry has no {key}")
        values[key] = value
    try:
        url = urlsplit(values["repository"])
        valid = (
            url.scheme == "https"
            and url.hostname is not None
            and url.username is None
            and url.password is None
            and not url.fragment
            and not url.query
        )
        valid = valid and (url.port is None or url.port > 0)
    except ValueError:
        valid = False
    if not valid:
        raise ValueError(
            "The approved publishing URL must be HTTPS without embedded credentials"
        )
    environment = dict(os.environ)
    for key in ("UV_PUBLISH_TOKEN", "UV_PUBLISH_INDEX", "UV_PUBLISH_CHECK_URL"):
        environment.pop(key, None)
    environment.update(
        UV_PUBLISH_URL=values["repository"],
        UV_PUBLISH_USERNAME=values["username"],
        UV_PUBLISH_PASSWORD=values["password"],
    )
    return environment


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--config-file", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    directory = args.directory.resolve()
    checker = runpy.run_path(str(Path(__file__).with_name("check-python-release.py")))
    checker["verify"](directory)
    try:
        environment = publisher_environment(args.config_file, args.repository)
    except ValueError as error:
        parser.error(str(error))
    command = [
        sys.executable,
        "-m",
        "uv",
        "publish",
        "--no-config",
        "--trusted-publishing",
        "never",
        "--keyring-provider",
        "disabled",
    ]
    if args.dry_run:
        command.append("--dry-run")
    command.extend(str(path) for path in sorted(directory.glob("*.whl")))
    subprocess.run(command, env=environment, check=True)


if __name__ == "__main__":
    main()
