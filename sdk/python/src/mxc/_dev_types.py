from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from ._lifecycle_types import PtySize


@dataclass(frozen=True, kw_only=True)
class JsonOptions:
    experimental: bool = False


@dataclass(frozen=True, kw_only=True)
class PtyJsonOptions:
    experimental: bool = False
    size: PtySize = field(default_factory=PtySize)


@dataclass(frozen=True, kw_only=True)
class SpawnExtendedJsonOptions:
    experimental: bool = False
    stdio: Literal["pipes", "inherit", "merged_pipes"] = "pipes"


@dataclass(frozen=True, kw_only=True)
class PolicyPreparationOptions:
    experimental: bool = False


@dataclass(frozen=True, kw_only=True)
class PolicyFailureDetail:
    failure_class: int
    failure_reason: int
    required_action: int
    resource_kind: int
    value_kind: int
    flags: int
    requested_value: str
    required_value: str
    resource: str | None = None


@dataclass(frozen=True, kw_only=True)
class PolicyFailureResult:
    version: int
    minimum_reader_version: int
    outcome: int
    details: Sequence[PolicyFailureDetail]


@dataclass(frozen=True, kw_only=True)
class PolicyFailures:
    format_version: int
    results: Sequence[PolicyFailureResult]


@dataclass(frozen=True, kw_only=True)
class PolicyPreparationChange:
    operation: Literal["add", "remove", "replace"]
    path: str
    before: object
    after: object


@dataclass(frozen=True, kw_only=True)
class PreparedPolicyRequest:
    request_json: str
    changes: Sequence[PolicyPreparationChange]
