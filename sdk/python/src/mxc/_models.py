"""Strict conversion of SDK-owned data classes, not backend validation."""

import math
import re
import types
from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints

from ._errors import ErrorCode, MxcError


def camel(name: str) -> str:
    return re.sub(r"_([a-z])", lambda match: match[1].upper(), name)


def valid(value: object, annotation: Any) -> bool:
    origin = get_origin(annotation)
    arguments = get_args(annotation)
    if origin in (types.UnionType, Union):
        return any(valid(value, option) for option in arguments)
    if origin is Literal:
        return any(type(value) is type(option) and value == option for option in arguments)
    if origin in (list, tuple, Sequence):
        return isinstance(value, (list, tuple)) and all(valid(item, arguments[0]) for item in value)
    if origin in (dict, Mapping):
        return isinstance(value, Mapping) and all(
            valid(key, arguments[0]) and valid(item, arguments[1]) for key, item in value.items()
        )
    if annotation in (str, bool, int, float, type(None)):
        return type(value) is annotation and (not isinstance(value, float) or math.isfinite(value))
    if isinstance(annotation, type) and is_dataclass(annotation):
        return type(value) is annotation and all(
            valid(getattr(value, field.name), get_type_hints(annotation)[field.name])
            for field in fields(annotation)
        )
    return False


def model(value: object, expected: Any) -> dict[str, object]:
    if not valid(value, expected):
        raise MxcError(
            ErrorCode.MALFORMED_REQUEST, f"Invalid {getattr(expected, '__name__', expected)}"
        )
    result = serialize(value)
    if not isinstance(result, dict):
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Expected an SDK request or options object")
    return result


def serialize(value: object) -> object:
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.metadata.get("json", camel(field.name)): serialize(getattr(value, field.name))
            for field in fields(value)
            if getattr(value, field.name) is not None
        }
    if isinstance(value, Mapping):
        return {key: serialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [serialize(item) for item in value]
    return value
