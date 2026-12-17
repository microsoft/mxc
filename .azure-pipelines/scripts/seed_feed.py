#!/usr/bin/env python3
"""Seed the public MxcDependencies cargo feed from src/Cargo.lock.

The feed can be read without credentials, so cargo does not send a token when it reads.
As a result, cargo cannot make Azure Artifacts pull a missing crate from its crates.io
upstream. This script instead sends an authenticated request for each locked crate, which
makes the feed fetch and cache it. Later credential-free reads then resolve every dependency.

The script only reads Cargo.lock and never runs cargo or build scripts, so it is safe to run
against a fork's lockfile. Every crates.io entry must have a valid crate name and semver version
before any request is sent, because the names and versions become authenticated request paths.
"""
import json
import os
import re
import sys
import tomllib
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import NamedTuple

FEED_INDEX_URL = "https://pkgs.dev.azure.com/shine-oss/mxc/_packaging/MxcDependencies/Cargo/index"
CARGO_LOCK = "src/Cargo.lock"
MAX_WORKERS = 16
REQUEST_TIMEOUT = 30  # seconds; fail a stuck request instead of hanging the job
CRATES_IO_SOURCES = frozenset({
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
})
# crates.io package name syntax.
CRATE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
# https://semver.org grammar.
SEMVER = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


class Crate(NamedTuple):
    name: str
    version: str


class _NoFollowRedirects(urllib.request.HTTPRedirectHandler):
    """Return the feed's redirect response instead of following it.

    An authenticated request for an uncached crate triggers the upstream save and then
    answers with a 302 to blob storage. The save has already happened, so following the
    redirect would only download the crate and resend the token to another host.
    """

    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    # Route every other redirect status through the same no-follow handler.
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_opener = urllib.request.build_opener(_NoFollowRedirects)


def _authenticated_get(url: str, token: str) -> None:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        _opener.open(request, timeout=REQUEST_TIMEOUT).close()
    except OSError as error:
        raise RuntimeError(f"{url}: {error}") from error


def _path_segment(value: str) -> str:
    # '+' (semver build metadata) stays literal to match the URLs cargo requests.
    return urllib.parse.quote(value, safe="+")


def _sparse_index_path(name: str) -> str:
    """Path cargo uses to locate a crate in a sparse index."""
    name = name.lower()
    if len(name) == 1:
        segments = ["1", name]
    elif len(name) == 2:
        segments = ["2", name]
    elif len(name) == 3:
        segments = ["3", name[0], name]
    else:
        segments = [name[:2], name[2:4], name]
    return "/".join(_path_segment(segment) for segment in segments)


def _seed_crate(crate: Crate, download_template: str, token: str) -> None:
    _authenticated_get(f"{FEED_INDEX_URL}/{_sparse_index_path(crate.name)}", token)
    download_url = download_template.replace("{crate}", _path_segment(crate.name)).replace(
        "{version}", _path_segment(crate.version)
    )
    _authenticated_get(download_url, token)


def _escape_logging_commands(text: str) -> str:
    # Azure Pipelines runs a "##vso[" logging command found anywhere in an output line.
    return text.replace("##", r"#\x23")


def _read_locked_crates() -> list[Crate]:
    """Return the crates.io packages in Cargo.lock, or raise ValueError naming every invalid one."""
    with open(CARGO_LOCK, "rb") as lockfile:
        packages = tomllib.load(lockfile).get("package", [])
    crates: list[Crate] = []
    invalid: list[str] = []
    for package in packages:
        if package.get("source") not in CRATES_IO_SOURCES:
            continue
        name, version = package.get("name"), package.get("version")
        if (
            isinstance(name, str)
            and isinstance(version, str)
            and CRATE_NAME.fullmatch(name)
            and SEMVER.fullmatch(version)
        ):
            crates.append(Crate(name, version))
        else:
            invalid.append(f"name={name!r} version={version!r}")
    if invalid:
        raise ValueError(f"{CARGO_LOCK} has invalid crates.io entries: {'; '.join(invalid)}")
    return crates


def main() -> int:
    token = os.environ.get("SYSTEM_ACCESSTOKEN")
    if not token:
        print("SYSTEM_ACCESSTOKEN is not set; cannot authenticate to the feed")
        return 1

    try:
        crates = _read_locked_crates()
    except ValueError as error:
        print(_escape_logging_commands(str(error)))
        return 1

    try:
        with urllib.request.urlopen(f"{FEED_INDEX_URL}/config.json", timeout=REQUEST_TIMEOUT) as response:
            config = json.load(response)
    except (OSError, ValueError) as error:
        print(f"Failed to read the feed's download URL template: {error!r}")
        return 1
    download_template = config.get("dl") if isinstance(config, dict) else None
    if not isinstance(download_template, str) or not download_template:
        print("Failed to read the feed's download URL template: config.json has no non-empty \"dl\" string")
        return 1

    print(f"Seeding {len(crates)} crates.io crates into MxcDependencies")

    failures: list[str] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        future_to_crate = {
            pool.submit(_seed_crate, crate, download_template, token): crate for crate in crates
        }
        for future in as_completed(future_to_crate):
            crate = future_to_crate[future]
            try:
                future.result()
            except Exception as error:
                failures.append(f"{crate.name} {crate.version}: {error}")

    if failures:
        print(f"Failed to seed {len(failures)} of {len(crates)} crates:")
        for failure in sorted(failures):
            print(f"  {failure}")
        return 1

    print(f"Seeded all {len(crates)} crates")
    return 0


if __name__ == "__main__":
    sys.exit(main())
