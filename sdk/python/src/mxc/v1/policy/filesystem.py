import os
import subprocess
import sys
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..._models import model


@dataclass(frozen=True)
class FilesystemPolicyResult:
    readonly_paths: tuple[str, ...] = ()
    readwrite_paths: tuple[str, ...] = ()


@dataclass(frozen=True, kw_only=True)
class ToolsPolicyOptions:
    container_type: Literal["processcontainer"] | None = None


def _env(environment: Mapping[str, str] | None) -> dict[str, str]:
    source = dict(environment if environment is not None else os.environ)
    return {key.upper(): value for key, value in source.items()} if os.name == "nt" else source


def _unique(values: Sequence[str]) -> tuple[str, ...]:
    result: dict[str, str] = {}
    for value in values:
        path = os.path.abspath(value)
        result.setdefault(os.path.normcase(path), path)
    return tuple(result.values())


def _directory(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError as error:
        warnings.warn(f"MXC directory discovery failed: {error}", RuntimeWarning, stacklevel=2)
        return False


def _windows_directory() -> str:
    return (
        os.environ.get("SystemRoot", "").strip()
        or os.environ.get("WINDIR", "").strip()
        or r"C:\Windows"
    )


def _comparison_path(path: str) -> str:
    value = os.path.normcase(os.path.abspath(path))
    if os.name == "nt":
        if value.startswith("\\\\?\\unc\\"):
            value = "\\\\" + value[8:]
        elif value.startswith(("\\\\?\\", "\\\\.\\")):
            value = value[4:]
    return os.path.normpath(value).rstrip(os.sep)


def _critical(path: str) -> bool:
    roots = (
        [_windows_directory()]
        if os.name == "nt"
        else ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/boot", "/proc", "/sys", "/dev"]
    )
    candidate = _comparison_path(path)
    return any(
        candidate == root or candidate.startswith(root + os.sep)
        for root in map(_comparison_path, roots)
    )


def _already_accessible(path: str) -> bool:
    if sys.platform != "win32":
        return False
    try:
        executable = Path(_windows_directory()) / "System32/icacls.exe"
        result = subprocess.run(
            [str(executable), path],
            check=True,
            capture_output=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return b"ALL APPLICATION PACKAGES" in result.stdout or b"S-1-15-2-1" in result.stdout
    except (OSError, subprocess.SubprocessError) as error:
        warnings.warn(
            f"MXC tool-policy ACL inspection failed; retaining directory: {error}",
            RuntimeWarning,
            stacklevel=2,
        )
        return False


def get_available_tools_policy(
    environment: Mapping[str, str] | None = None,
    options: ToolsPolicyOptions | None = None,
) -> FilesystemPolicyResult:
    selected = options if options is not None else ToolsPolicyOptions()
    model(selected, ToolsPolicyOptions)
    env = _env(environment)
    path_dirs = [value for value in env.get("PATH", "").split(os.pathsep) if value]
    paths = [*path_dirs]
    for name in ("PYTHONPATH", "PSModulePath", "NODE_PATH", "LD_LIBRARY_PATH"):
        key = name.upper() if os.name == "nt" else name
        paths.extend(value for value in env.get(key, "").split(os.pathsep) if value)
    for key in (
        "PYTHONHOME",
        "VCINSTALLDIR",
        "VSINSTALLDIR",
        "VCPKG_ROOT",
        "GOPATH",
        "GOROOT",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "JAVA_HOME",
        "NVM_HOME",
        "NVM_SYMLINK",
        "DOTNET_ROOT",
        "CONDA_PREFIX",
        "VIRTUAL_ENV",
        "PYENV_ROOT",
    ):
        if value := env.get(key, "").strip():
            paths.append(value)
    readonly = tuple(
        path
        for path in _unique(paths)
        if _directory(Path(path))
        and not _critical(path)
        and not (selected.container_type == "processcontainer" and _already_accessible(path))
    )
    writable: tuple[str, ...] = ()
    if (
        os.name == "nt"
        and env.get("USERPROFILE")
        and any((Path(path) / "pwsh.exe").is_file() for path in path_dirs)
    ):
        writable = (
            str(
                Path(env["USERPROFILE"]) / "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"
            ),
        )
    return FilesystemPolicyResult(readonly, writable)


def get_user_profile_policy(
    environment: Mapping[str, str] | None = None,
) -> FilesystemPolicyResult:
    env = _env(environment)
    paths = []
    if os.name == "nt":
        if env.get("LOCALAPPDATA"):
            programs = Path(env["LOCALAPPDATA"]) / "Programs"
            if _directory(programs):
                try:
                    paths = [str(path) for path in programs.iterdir() if _directory(path)]
                except OSError as error:
                    warnings.warn(f"MXC user-program discovery failed: {error}", RuntimeWarning)
    elif env.get("HOME"):
        paths = [
            str(path)
            for name in ("bin", "lib")
            if _directory(path := Path(env["HOME"]) / ".local" / name)
        ]
    return FilesystemPolicyResult(_unique(paths))


def get_temporary_files_policy(
    environment: Mapping[str, str] | None = None,
) -> FilesystemPolicyResult:
    env = _env(environment)
    path = env.get("TEMP", env.get("TMP")) if os.name == "nt" else env.get("TMPDIR", "/tmp")
    return FilesystemPolicyResult(
        readwrite_paths=(path,) if path and _directory(Path(path)) else (),
    )
