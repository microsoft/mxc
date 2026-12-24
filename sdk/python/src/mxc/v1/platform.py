from dataclasses import dataclass
from typing import Literal

from .._json import object_value, string, strings
from .._models import read_model
from .._native import native
from .errors import ErrorCode, MxcError


@dataclass(frozen=True)
class PlatformSupport:
    is_supported: bool
    reason: str | None
    available_methods: tuple[str, ...]
    bubblewrap_network: "BubblewrapNetworkSupport | None" = None


@dataclass(frozen=True)
class BubblewrapNetworkSupport:
    proxy_enforcement: Literal["supported", "unsupported"]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class AvailableBackend:
    backend: str
    tier: str | None
    capabilities: tuple[str, ...]
    warnings: tuple[str, ...]


def get_platform_support() -> PlatformSupport:
    value = object_value(native().owned_json("mxc_platform_support_json"), "platform support")
    supported = value.get("isSupported")
    if not isinstance(supported, bool):
        raise MxcError(ErrorCode.BACKEND_ERROR, "Invalid native platform support flag")
    reason = value.get("reason")
    return PlatformSupport(
        supported,
        string(reason, "reason") if reason is not None else None,
        strings(value.get("availableMethods"), "available methods"),
        read_model(BubblewrapNetworkSupport, value["bubblewrapNetwork"])
        if value.get("bubblewrapNetwork") is not None
        else None,
    )


def get_available_backends() -> tuple[AvailableBackend, ...]:
    value = native().owned_json("mxc_available_backends_json")
    if not isinstance(value, list):
        raise MxcError(ErrorCode.BACKEND_ERROR, "Invalid native backend discovery array")
    result = []
    for entry in value:
        backend = object_value(entry, "backend")
        tier = backend.get("tier")
        result.append(
            AvailableBackend(
                string(backend.get("backend"), "backend name"),
                string(tier, "tier") if tier is not None else None,
                strings(backend.get("capabilities", []), "capabilities"),
                strings(backend.get("warnings", []), "warnings"),
            )
        )
    return tuple(result)
